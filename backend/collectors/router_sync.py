"""Optional router/DHCP lease & local /etc/ethers hostname synchronization."""

from __future__ import annotations

import ipaddress
import json
import socket
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

import httpx


_ALLOWED_LEASE_DIRS = ("/var/lib/misc", "/etc/pihole", "/var/log", "/tmp")


def _is_safe_lan_lease_host(hostname: str) -> bool:
    h = (hostname or "").strip().lower()
    if not h or h in ("metadata.google.internal", "metadata"):
        return False
    try:
        infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return False
    if not infos:
        return False
    for info in infos:
        ip_str = info[4][0].split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        if addr.is_link_local or not (addr.is_private or addr.is_loopback):
            return False
    return True


def _is_allowed_lease_file(raw_path: str) -> bool:
    try:
        resolved = Path(raw_path).resolve()
    except OSError:
        return False
    if resolved == Path("/etc/ethers").resolve():
        return True
    for base in _ALLOWED_LEASE_DIRS:
        try:
            if resolved.is_relative_to(Path(base).resolve()):
                return True
        except ValueError:
            continue
    return False


_LEASE_LOCK = threading.Lock()
_LEASE_CACHE: Tuple[float, str, Dict[str, str]] = (0.0, "", {})
_LEASE_TTL = 30.0


def parse_dnsmasq_leases(raw: str) -> Dict[str, str]:
    """Parse dnsmasq/OpenWrt/Pi-hole dhcp.leases (`ts mac ip hostname clientid`) into ip/mac -> hostname."""
    mapping: Dict[str, str] = {}
    for line in (raw or "").splitlines():
        parts = line.strip().split()
        if len(parts) < 4:
            continue
        mac = parts[1].strip().lower()
        ip = parts[2].strip()
        hostname = parts[3].strip()
        if not hostname or hostname == "*":
            continue
        if ip:
            mapping[ip] = hostname
        if mac and ":" in mac:
            mapping[mac] = hostname
    return mapping


def parse_ethers(raw: str) -> Dict[str, str]:
    """Parse `/etc/ethers` (`mac hostname_or_ip`) entries."""
    mapping: Dict[str, str] = {}
    for line in (raw or "").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            mac = parts[0].strip().lower()
            name = parts[1].strip()
            if mac and name:
                mapping[mac] = name
    return mapping


def parse_router_lease_payload(text: str) -> Dict[str, str]:
    """Auto-detect JSON (AdGuard/custom list/dict) or dnsmasq lease text."""
    stripped = (text or "").strip()
    if not stripped:
        return {}
    if stripped.startswith(("{", "[")):
        try:
            data = json.loads(stripped)
            mapping: Dict[str, str] = {}
            items: List[Dict[str, Any]] = []
            if isinstance(data, list):
                items = [x for x in data if isinstance(x, dict)]
            elif isinstance(data, dict):
                if isinstance(data.get("leases"), list):
                    items = [x for x in data["leases"] if isinstance(x, dict)]
                elif isinstance(data.get("static_leases"), list):
                    items = [x for x in data["static_leases"] if isinstance(x, dict)]
                else:
                    for k, v in data.items():
                        if isinstance(v, str) and v:
                            mapping[k.strip().lower()] = v.strip()
            for item in items:
                hn = str(item.get("hostname") or item.get("name") or "").strip()
                ip = str(item.get("ip") or "").strip()
                mac = str(item.get("mac") or "").strip().lower()
                if not hn or hn == "*":
                    continue
                if ip:
                    mapping[ip] = hn
                if mac:
                    mapping[mac] = hn
            return mapping
        except json.JSONDecodeError:
            pass
    return parse_dnsmasq_leases(stripped)


def collect_router_lease_map(source: str = "", force: bool = False) -> Dict[str, str]:
    """Return cached IP/MAC -> hostname map from /etc/ethers + optional dnsmasq/router lease source."""
    global _LEASE_CACHE
    src = (source or "").strip()
    now = time.time()
    with _LEASE_LOCK:
        if not force and _LEASE_CACHE[0] > now and _LEASE_CACHE[1] == src:
            return _LEASE_CACHE[2]

    merged: Dict[str, str] = {}
    ethers_path = Path("/etc/ethers")
    if ethers_path.exists():
        try:
            merged.update(parse_ethers(ethers_path.read_text(encoding="utf-8", errors="ignore")))
        except OSError:
            pass

    candidates = [src] if src else []
    if not candidates:
        for default_path in ("/var/lib/misc/dnsmasq.leases", "/etc/pihole/dhcp.leases"):
            if Path(default_path).exists():
                candidates.append(default_path)
                break

    for target in candidates:
        if not target:
            continue
        parsed = urlparse(target)
        if parsed.scheme in ("http", "https"):
            if not _is_safe_lan_lease_host(parsed.hostname or ""):
                continue
            try:
                resp = httpx.get(target, timeout=2.0, follow_redirects=False)
                if resp.status_code == 200:
                    merged.update(parse_router_lease_payload(resp.text))
            except Exception:
                pass
        else:
            if not _is_allowed_lease_file(target):
                continue
            p = Path(target).resolve()
            if p.exists() and p.is_file():
                try:
                    merged.update(parse_router_lease_payload(p.read_text(encoding="utf-8", errors="ignore")))
                except OSError:
                    pass

    with _LEASE_LOCK:
        _LEASE_CACHE = (time.time() + _LEASE_TTL, src, merged)
    return merged
