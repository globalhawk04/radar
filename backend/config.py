"""Configuration and runtime security defaults for RADAR."""

from __future__ import annotations

import ipaddress
import os
import secrets
from pathlib import Path
from typing import List


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("RADAR_DATA_DIR", BASE_DIR / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.environ.get("RADAR_DB_PATH", DATA_DIR / "radar.db"))
TOKEN_FILE = Path(os.environ.get("RADAR_TOKEN_FILE", BASE_DIR / ".radar_token"))


def load_or_create_token() -> str:
    """Return the local API token from env or .radar_token file."""
    env_tok = os.environ.get("RADAR_TOKEN", "").strip()
    if env_tok:
        return env_tok
    if TOKEN_FILE.exists():
        tok = TOKEN_FILE.read_text(encoding="utf-8").strip()
        if tok:
            return tok
    tok = secrets.token_urlsafe(32)
    TOKEN_FILE.write_text(tok + "\n", encoding="utf-8")
    try:
        os.chmod(TOKEN_FILE, 0o600)
    except OSError:
        pass
    return tok


def parse_csv_env(name: str, default: List[str]) -> List[str]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return list(default)
    return [item.strip() for item in raw.split(",") if item.strip()]


class Settings:
    """Runtime settings with safe anti-self-lockout defaults."""

    def __init__(self) -> None:
        self.host: str = os.environ.get("RADAR_HOST", "127.0.0.1")
        self.port: int = int(os.environ.get("RADAR_PORT", "8765"))
        self.api_token: str = load_or_create_token()
        self.db_path: Path = DB_PATH

        # Firewall starts in dry-run unless explicitly armed via API/env
        self.firewall_armed: bool = os.environ.get("RADAR_FIREWALL_ARMED", "0") == "1"
        self.auto_enforce: bool = os.environ.get("RADAR_AUTO_ENFORCE", "1") == "1"

        # Strict allowlist: never ban loopback or explicitly trusted admin CIDRs
        self.allowlist_cidrs: List[str] = parse_csv_env(
            "RADAR_ALLOWLIST_CIDRS",
            ["127.0.0.0/8", "::1/128"],
        )

        # Only trust X-Forwarded-For / X-Real-IP when peer IP belongs to trusted proxies
        self.trusted_proxy_cidrs: List[str] = parse_csv_env(
            "RADAR_TRUSTED_PROXY_CIDRS",
            ["127.0.0.1/32", "::1/128"],
        )

        # Optional threat-intel API keys
        self.abuseipdb_api_key: str = os.environ.get("ABUSEIPDB_API_KEY", "").strip()

        # Threat scoring thresholds
        self.tarpit_threshold: int = int(os.environ.get("RADAR_TARPIT_THRESHOLD", "35"))
        self.jail_threshold: int = int(os.environ.get("RADAR_JAIL_THRESHOLD", "65"))
        self.ban_threshold: int = int(os.environ.get("RADAR_BAN_THRESHOLD", "95"))
        self.score_window_seconds: int = int(os.environ.get("RADAR_SCORE_WINDOW", "900"))

        # Allowed directories for Nginx/Caddy log tailing
        self.log_tail_paths: List[str] = parse_csv_env("RADAR_LOG_PATHS", [])

        # Server-side background LAN/ARP scanning & integrity alerting
        self.bg_scan_enabled: bool = os.environ.get("RADAR_BG_SCAN", "1") == "1"
        self.bg_scan_interval: int = max(10, min(3600, int(os.environ.get("RADAR_BG_SCAN_INTERVAL", "30"))))
        self.alert_ignore_random_mac: bool = os.environ.get("RADAR_ALERT_IGNORE_RANDOM_MAC", "1") == "1"
        self.webhook_url: str = os.environ.get("RADAR_WEBHOOK_URL", "").strip()
        self.router_lease_source: str = os.environ.get("RADAR_ROUTER_LEASE_SOURCE", "").strip()

        # Router geo-cache: one-time public-IP geolocation lookup per newly-seen
        # gateway MAC, to suggest an approximate location the operator can edit
        # or replace. Set to 0 to go fully offline/manual (see geocache.py).
        self.geocache_auto_lookup: bool = os.environ.get("RADAR_GEOCACHE_AUTO", "1") == "1"

    def is_allowlisted(self, ip_str: str) -> bool:
        """Check whether an IP falls into hard-coded or dynamic allowlist CIDRs."""
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        if addr.is_loopback:
            return True
        for cidr in self.allowlist_cidrs:
            try:
                if addr in ipaddress.ip_network(cidr, strict=False):
                    return True
            except ValueError:
                continue
        return False

    def is_trusted_proxy(self, ip_str: str) -> bool:
        """Return True if ip_str is a trusted reverse proxy allowed to set forwarding headers."""
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        for cidr in self.trusted_proxy_cidrs:
            try:
                if addr in ipaddress.ip_network(cidr, strict=False):
                    return True
            except ValueError:
                continue
        return False


settings = Settings()
