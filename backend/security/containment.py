"""Containment engine: allowlisting, tarpit, honeypot jail, and safe nftables enforcement."""

from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
import time
from typing import Any, Dict, List, Optional

from backend.config import settings
from backend.storage import RadarStorage


NFT_TABLE = "radar_shield"
NFT_SET_V4 = "blocked_v4"
NFT_SET_V6 = "blocked_v6"


class ContainmentManager:
    """Applies tiered defensive containment with dry-run safety and allowlist guards."""

    def __init__(self, storage: RadarStorage) -> None:
        self.storage = storage

    def apply_action(
        self,
        *,
        ip: str,
        action: str,
        reason: str = "manual",
        ttl_seconds: int = 3600,
    ) -> Dict[str, Any]:
        """Apply monitor, allowlist, tarpit, jail, or ban to an IP address."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError as exc:
            return {"ok": False, "error": f"invalid IP address: {exc}"}

        action = action.lower().strip()
        if action not in ("monitored", "monitor", "allowlisted", "allowlist", "tarpitted", "tarpit", "jailed", "jail", "banned", "ban"):
            return {"ok": False, "error": f"unsupported action: {action}"}

        norm_status = {
            "monitor": "monitored",
            "monitored": "monitored",
            "allowlist": "allowlisted",
            "allowlisted": "allowlisted",
            "tarpit": "tarpitted",
            "tarpitted": "tarpitted",
            "jail": "jailed",
            "jailed": "jailed",
            "ban": "banned",
            "banned": "banned",
        }[action]

        # Anti-self-lockout guard
        if norm_status in ("tarpitted", "jailed", "banned"):
            existing = self.storage.get_actor(str(addr))
            if settings.is_allowlisted(str(addr)) or (existing and existing.get("status") == "allowlisted"):
                return {
                    "ok": False,
                    "blocked_by_allowlist": True,
                    "error": f"{addr} is allowlisted and cannot be restricted",
                }

        expires_at: Optional[float] = None
        if norm_status in ("tarpitted", "jailed", "banned") and ttl_seconds > 0:
            expires_at = time.time() + ttl_seconds

        actor = self.storage.set_actor_status(str(addr), norm_status, ban_expires_at=expires_at)

        cmd_str = ""
        mode = "software"
        success = True

        if norm_status == "banned":
            fw_res = self._nft_ban(addr, ttl_seconds)
            cmd_str = fw_res["command"]
            mode = fw_res["mode"]
            success = fw_res["success"]
        elif norm_status in ("monitored", "allowlisted"):
            fw_res = self._nft_unban(addr)
            cmd_str = fw_res["command"]
            mode = fw_res["mode"]
            success = fw_res["success"]

        self.storage.record_enforcement(
            ip=str(addr),
            action=norm_status,
            mode=mode,
            reason=reason,
            ttl_seconds=ttl_seconds if expires_at else 0,
            command=cmd_str,
            success=success,
        )

        return {
            "ok": True,
            "actor": actor,
            "mode": mode,
            "command": cmd_str,
            "firewall_success": success,
        }

    def auto_enforce_recommendation(self, evaluation: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Automatically escalate actor status if auto_enforce is enabled and risk crosses threshold."""
        if not settings.auto_enforce or not evaluation.get("flagged"):
            return None

        ip = evaluation["ip"]
        rec = evaluation.get("recommended_action", "monitored")
        actor = evaluation.get("actor") or {}
        cur = actor.get("status", "monitored")

        rank = {"monitored": 0, "tarpitted": 1, "jailed": 2, "banned": 3, "allowlisted": 99}
        if cur == "allowlisted" or rec == "allowlisted":
            return None
        if rank.get(rec, 0) <= rank.get(cur, 0):
            return None

        ttl = {"tarpitted": 600, "jailed": 1800, "banned": 3600}.get(rec, 1800)
        return self.apply_action(
            ip=ip,
            action=rec,
            reason=f"auto_score:{actor.get('score', 0)}",
            ttl_seconds=ttl,
        )

    def _nft_ban(self, addr: ipaddress.IPv4Address | ipaddress.IPv6Address, ttl_seconds: int) -> Dict[str, Any]:
        set_name = NFT_SET_V4 if addr.version == 4 else NFT_SET_V6
        timeout_part = f" timeout {max(60, int(ttl_seconds))}s" if ttl_seconds > 0 else ""
        elem_cmd = f"nft add element inet {NFT_TABLE} {set_name} {{ {addr}{timeout_part} }}"

        if not settings.firewall_armed:
            return {"mode": "dry_run", "command": elem_cmd, "success": True}

        if not shutil.which("nft"):
            return {"mode": "missing_nft", "command": elem_cmd, "success": False}

        ok = self._ensure_nft_table() and self._run_nft(
            ["add", "element", "inet", NFT_TABLE, set_name, "{", f"{addr}{timeout_part}", "}"]
        )
        return {"mode": "armed", "command": elem_cmd, "success": ok}

    def _nft_unban(self, addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Dict[str, Any]:
        set_name = NFT_SET_V4 if addr.version == 4 else NFT_SET_V6
        elem_cmd = f"nft delete element inet {NFT_TABLE} {set_name} {{ {addr} }}"

        if not settings.firewall_armed:
            return {"mode": "dry_run", "command": elem_cmd, "success": True}

        if not shutil.which("nft"):
            return {"mode": "missing_nft", "command": elem_cmd, "success": False}

        # Best-effort delete; element may not exist in nft set
        self._run_nft(["delete", "element", "inet", NFT_TABLE, set_name, "{", str(addr), "}"])
        return {"mode": "armed", "command": elem_cmd, "success": True}

    def _ensure_nft_table(self) -> bool:
        ruleset = "\n".join(
            [
                f"add table inet {NFT_TABLE}",
                f"add set inet {NFT_TABLE} {NFT_SET_V4} {{ type ipv4_addr; flags timeout; }}",
                f"add set inet {NFT_TABLE} {NFT_SET_V6} {{ type ipv6_addr; flags timeout; }}",
                f"add chain inet {NFT_TABLE} input {{ type filter hook input priority -10; policy accept; }}",
                f"add rule inet {NFT_TABLE} input ip saddr @{NFT_SET_V4} drop",
                f"add rule inet {NFT_TABLE} input ip6 saddr @{NFT_SET_V6} drop",
            ]
        )
        # Check if table already exists first to avoid duplicate rules
        if self._run_nft(["list", "table", "inet", NFT_TABLE]):
            return True
        prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
        try:
            res = subprocess.run(
                [*prefix, "nft", "-f", "-"],
                input=ruleset,
                text=True,
                capture_output=True,
                timeout=4,
                check=False,
            )
            return res.returncode == 0
        except Exception:
            return False

    def _run_nft(self, args: List[str]) -> bool:
        prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
        try:
            res = subprocess.run(
                [*prefix, "nft", *args],
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            return res.returncode == 0
        except Exception:
            return False
