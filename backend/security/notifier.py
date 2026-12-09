"""Asynchronous outbound webhook alerting (Slack, Discord, ntfy, or generic JSON)."""

from __future__ import annotations

import ipaddress
import time
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import httpx


def _validate_webhook_url(url: str) -> Optional[str]:
    u = (url or "").strip()
    if not u:
        return None
    parsed = urlparse(u)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("metadata.google.internal", "metadata"):
        return None
    try:
        addr = ipaddress.ip_address(host)
        if addr.is_link_local:
            return None
    except ValueError:
        pass
    return u


def build_webhook_payload(url: str, alert: Dict[str, Any]) -> Dict[str, Any]:
    """Format a RADAR alert payload compatible with Discord, Slack, ntfy, or generic JSON hooks."""
    sev = str(alert.get("severity") or "info").upper()
    cat = str(alert.get("category") or "alert")
    subj = str(alert.get("subject") or "")
    details = str(alert.get("details") or "")
    text = f"[RADAR {sev}] {cat} — {subj}: {details}".strip()
    host = (urlparse(url).hostname or "").lower()

    if "discord.com" in host or "discordapp.com" in host:
        return {"content": text[:1900], "username": "RADAR Watchtower"}
    if "hooks.slack.com" in host:
        return {"text": text}
    return {
        "service": "radar",
        "ts": alert.get("ts") or time.time(),
        "severity": alert.get("severity", "info"),
        "source": alert.get("source", "radar"),
        "category": cat,
        "subject": subj,
        "details": details,
        "text": text,
        "message": text,
    }


async def send_webhook_alert(url: str, alert: Dict[str, Any]) -> Dict[str, Any]:
    """Send an alert notification to a configured webhook URL with short timeout."""
    clean_url = _validate_webhook_url(url)
    if not clean_url:
        return {"ok": False, "error": "invalid or empty webhook URL"}

    payload = build_webhook_payload(clean_url, alert)
    headers: Dict[str, str] = {"Content-Type": "application/json"}
    host = (urlparse(clean_url).hostname or "").lower()
    if "ntfy" in host:
        headers["Title"] = f"RADAR {str(alert.get('severity', 'info')).upper()}: {alert.get('category', 'alert')}"

    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            if "ntfy" in host and not clean_url.endswith(".json"):
                resp = await client.post(
                    clean_url,
                    content=payload["text"].encode("utf-8"),
                    headers={"Title": headers["Title"], "Priority": "high" if alert.get("severity") == "critical" else "default"},
                )
            else:
                resp = await client.post(clean_url, json=payload, headers=headers)
        return {"ok": 200 <= resp.status_code < 300, "status_code": resp.status_code}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
