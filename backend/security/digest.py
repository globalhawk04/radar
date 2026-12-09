"""Periodic security digest generator for RADAR."""

from __future__ import annotations

import time
from collections import Counter
from typing import Any, Dict, List

from backend.storage import RadarStorage


def build_security_digest(storage: RadarStorage, hours: int = 24) -> Dict[str, Any]:
    """Summarize threat events, containment actions, LAN alerts, and actors over the last N hours."""
    cutoff = time.time() - max(1, hours) * 3600
    events = [e for e in storage.list_threat_events(limit=500) if float(e.get("ts") or 0) >= cutoff]
    alerts = [a for a in storage.list_security_alerts(limit=300) if float(a.get("ts") or 0) >= cutoff]
    actors = storage.list_actors(limit=200)
    enforcements = [e for e in storage.list_enforcement_log(limit=200) if float(e.get("ts") or 0) >= cutoff]

    top_ips = Counter(e.get("ip", "") for e in events if e.get("ip")).most_common(5)
    cat_counts = Counter(e.get("category", "unknown") for e in events).most_common(5)
    sev_counts = Counter(a.get("severity", "info") for a in alerts)

    banned = [a["ip"] for a in actors if a.get("status") == "banned"]
    jailed = [a["ip"] for a in actors if a.get("status") == "jailed"]
    new_lan = [a for a in alerts if a.get("category") == "new_lan_device"]

    lines: List[str] = [
        f"RADAR {hours}h Security Digest",
        f"- Threat Events: {len(events)} | Enforcement Actions: {len(enforcements)}",
        f"- Active Containment: {len(banned)} banned, {len(jailed)} jailed",
        f"- Security Alerts: {len(alerts)} (critical={sev_counts.get('critical', 0)}, high={sev_counts.get('high', 0)}, medium={sev_counts.get('medium', 0)})",
        f"- New LAN Devices: {len(new_lan)}",
    ]
    if top_ips:
        lines.append("- Top Source IPs: " + ", ".join(f"{ip} ({cnt})" for ip, cnt in top_ips))
    if cat_counts:
        lines.append("- Top Categories: " + ", ".join(f"{cat} ({cnt})" for cat, cnt in cat_counts))

    return {
        "hours": hours,
        "generated_at": time.time(),
        "events_count": len(events),
        "enforcements_count": len(enforcements),
        "alerts_count": len(alerts),
        "alerts_by_severity": dict(sev_counts),
        "banned_count": len(banned),
        "jailed_count": len(jailed),
        "new_lan_devices_count": len(new_lan),
        "top_ips": [{"ip": ip, "count": cnt} for ip, cnt in top_ips],
        "top_categories": [{"category": cat, "count": cnt} for cat, cnt in cat_counts],
        "summary_text": "\n".join(lines),
    }
