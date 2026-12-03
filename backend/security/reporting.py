"""Threat-intel enrichment (RDAP / rDNS / AbuseIPDB) and evidence-backed abuse reporting."""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import socket
from typing import Any, Dict, List, Optional

import httpx

from backend.config import settings
from backend.storage import RadarStorage


def _reverse_dns(ip: str) -> str:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return ""


def _extract_abuse_email(rdap_json: Dict[str, Any]) -> str:
    """Walk RDAP entity vCard arrays to find an abuse contact email."""
    def _scan_entities(entities: List[Dict[str, Any]]) -> str:
        for ent in entities or []:
            roles = [r.lower() for r in (ent.get("roles") or [])]
            vcard = ent.get("vcardArray") or []
            email_found = ""
            if len(vcard) == 2 and isinstance(vcard[1], list):
                for prop in vcard[1]:
                    if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "email":
                        email_found = str(prop[3])
                        if "abuse" in roles:
                            return email_found
            nested = _scan_entities(ent.get("entities") or [])
            if nested:
                return nested
            if email_found and "abuse" in email_found.lower():
                return email_found
        return ""

    return _scan_entities(rdap_json.get("entities") or [])


async def enrich_ip(ip: str, storage: RadarStorage) -> Dict[str, Any]:
    """Enrich an IP with reverse DNS, RDAP network/ASN info, and optional AbuseIPDB reputation."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError as exc:
        return {"ip": ip, "error": str(exc)}

    if addr.is_private or addr.is_loopback or addr.is_link_local:
        intel = {
            "ip": str(addr),
            "scope": "private_or_local",
            "rdns": await asyncio.to_thread(_reverse_dns, str(addr)),
            "network_name": "Local / Private Network",
            "country": "LOCAL",
            "abuse_email": "",
        }
        storage.update_actor_intel(str(addr), intel)
        return intel

    rdns = await asyncio.to_thread(_reverse_dns, str(addr))
    intel: Dict[str, Any] = {
        "ip": str(addr),
        "scope": "public",
        "rdns": rdns,
        "network_name": "",
        "country": "",
        "cidr": "",
        "abuse_email": "",
        "abuseipdb_confidence": None,
    }

    async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
        try:
            r = await client.get(f"https://rdap.org/ip/{addr}")
            if r.status_code == 200:
                data = r.json()
                intel["network_name"] = data.get("name", "")
                intel["country"] = data.get("country", "")
                start = data.get("startAddress", "")
                end = data.get("endAddress", "")
                intel["cidr"] = f"{start} - {end}" if start and end else ""
                intel["abuse_email"] = _extract_abuse_email(data)
        except Exception as exc:
            intel["rdap_error"] = str(exc)

        if settings.abuseipdb_api_key:
            try:
                ar = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={
                        "Key": settings.abuseipdb_api_key,
                        "Accept": "application/json",
                    },
                    params={"ipAddress": str(addr), "maxAgeInDays": "90"},
                )
                if ar.status_code == 200:
                    adata = (ar.json() or {}).get("data") or {}
                    intel["abuseipdb_confidence"] = adata.get("abuseConfidenceScore")
                    intel["isp"] = adata.get("isp", "")
                    intel["usage_type"] = adata.get("usageType", "")
            except Exception:
                pass

    storage.update_actor_intel(str(addr), intel)
    return intel


def build_abuse_report(ip: str, storage: RadarStorage) -> Dict[str, Any]:
    """Build a structured, evidence-backed abuse report packet from recorded events & honeypot logs."""
    actor = storage.get_actor(ip) or {"ip": ip, "score": 0, "status": "monitored", "tags": [], "intel": {}}
    events = storage.list_threat_events(ip=ip, limit=25)
    hp_logs = storage.list_honeypot_logs(ip=ip, limit=15)
    intel = actor.get("intel") or {}

    lines = [
        f"Abuse Incident Report for Source IP: {ip}",
        f"Generated (UTC): {dt.datetime.now(dt.timezone.utc).isoformat()}",
        f"Network / RDAP: {intel.get('network_name', 'Unknown')} ({intel.get('cidr', 'N/A')})",
        f"Reverse DNS: {intel.get('rdns', 'N/A')}",
        f"Threat Score: {actor.get('score', 0)} | Categories: {', '.join(actor.get('tags', [])) or 'N/A'}",
        "",
        "Observed Malicious / Unauthorized Activity Samples (UTC):",
    ]

    for ev in events[:12]:
        ts_iso = dt.datetime.fromtimestamp(ev["ts"], tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        lines.append(
            f" - [{ts_iso}] site={ev['site']} {ev['method']} {ev['path']} "
            f"(status={ev['status_code']}, category={ev['category']}, detail={ev['details']})"
        )

    if hp_logs:
        lines.append("")
        lines.append("Honeypot / Deception Sandbox Captures (UTC):")
        for hp in hp_logs[:8]:
            ts_iso = dt.datetime.fromtimestamp(hp["ts"], tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            lines.append(f" - [{ts_iso}] {hp['method']} {hp['path']} lure={hp['lure_hit']}")

    report_text = "\n".join(lines)
    return {
        "ip": ip,
        "to_abuse_email": intel.get("abuse_email", ""),
        "subject": f"[Abuse Report] Automated probing/attacks from {ip}",
        "categories": actor.get("tags", []),
        "event_count": len(events),
        "honeypot_hits": len(hp_logs),
        "report_text": report_text,
        "abuseipdb_configured": bool(settings.abuseipdb_api_key),
    }


async def submit_to_abuseipdb(ip: str, comment: str, categories: Optional[List[int]] = None) -> Dict[str, Any]:
    """Submit an abuse report to AbuseIPDB when ABUSEIPDB_API_KEY is configured."""
    if not settings.abuseipdb_api_key:
        return {"ok": False, "error": "ABUSEIPDB_API_KEY is not configured"}

    cats = categories or [18, 21]  # 18=Brute-Force, 21=Web App Attack
    async with httpx.AsyncClient(timeout=8.0) as client:
        res = await client.post(
            "https://api.abuseipdb.com/api/v2/report",
            headers={
                "Key": settings.abuseipdb_api_key,
                "Accept": "application/json",
            },
            data={
                "ip": ip,
                "categories": ",".join(str(c) for c in cats),
                "comment": comment[:1024],
            },
        )
        if res.status_code in (200, 201):
            return {"ok": True, "response": res.json()}
        return {"ok": False, "status_code": res.status_code, "error": res.text[:300]}
