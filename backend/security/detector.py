"""Web attack & pen-test detector, canary tripwires, and sliding-window threat scorer."""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from collections import defaultdict, deque
from typing import Any, Deque, Dict, List, Optional, Tuple
from urllib.parse import unquote

from backend.config import settings
from backend.security.explainer import _fill_explanation
from backend.security.payload_decoder import analyze_payload, fingerprint_http_client
from backend.storage import RadarStorage


CANARY_PATHS = (
    "/.env.production.bak",
    "/internal-admin-backup",
    "/api/v1/debug-keys",
    "/backup.sql.gz",
    "/wp-config.php~",
    "/admin-secret-vault",
)

RECON_PATHS = (
    "/.env",
    "/.git/",
    "/.aws/",
    "/.ssh/",
    "/wp-login.php",
    "/wp-admin",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/pma",
    "/actuator",
    "/server-status",
    "/cgi-bin/",
    "/.ds_store",
    "/config.json",
)

SCANNER_UAS = (
    "sqlmap",
    "nikto",
    "nuclei",
    "gobuster",
    "dirbuster",
    "ffuf",
    "masscan",
    "zgrab",
    "wpscan",
    "acunetix",
    "nessus",
    "hydra",
    "wfuzz",
    "nmap scripting",
)

PAYLOAD_RULES: List[Tuple[str, str, int, re.Pattern[str]]] = [
    (
        "ssrf_probe",
        "critical",
        50,
        re.compile(r"(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)", re.I),
    ),
    (
        "rce_ssti_probe",
        "critical",
        50,
        re.compile(r"(\$\{jndi:|;\s*(cat|curl|wget|bash|sh|id|uname)\b|\$\((curl|wget|bash|sh)\b|\{\{7\*7\}\})", re.I),
    ),
    (
        "sqli_probe",
        "high",
        40,
        re.compile(r"(union\s+(all\s+)?select|sleep\(\d+\)|benchmark\(|'\s*or\s*'1'='1|information_schema)", re.I),
    ),
    (
        "path_traversal",
        "high",
        40,
        re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|/proc/self/environ)", re.I),
    ),
    (
        "xss_probe",
        "medium",
        25,
        re.compile(r"(<script\b|onerror\s*=|onload\s*=|javascript:alert\()", re.I),
    ),
]


def _normalize_ip(val: str) -> str:
    s = (val or "").strip()
    if not s:
        return s
    try:
        addr = ipaddress.ip_address(s)
        if addr.version == 6 and addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return s


def resolve_client_ip(
    peer_ip: str,
    x_forwarded_for: Optional[str] = None,
    x_real_ip: Optional[str] = None,
) -> str:
    """Resolve true client IP while preventing X-Forwarded-For spoofing from untrusted peers."""
    peer = _normalize_ip(peer_ip or "127.0.0.1")
    if not settings.is_trusted_proxy(peer):
        return peer

    if x_forwarded_for:
        # Walk right-to-left and pick first non-trusted-proxy IP if possible, else leftmost valid IP
        candidates = [_normalize_ip(c.strip()) for c in x_forwarded_for.split(",") if c.strip()]
        for cand in reversed(candidates):
            if _valid_ip(cand) and not settings.is_trusted_proxy(cand):
                return cand
        for cand in candidates:
            if _valid_ip(cand):
                return cand

    if x_real_ip:
        real_ip = _normalize_ip(x_real_ip.strip())
        if _valid_ip(real_ip):
            return real_ip

    return peer


def _valid_ip(val: str) -> bool:
    try:
        ipaddress.ip_address(val)
        return True
    except ValueError:
        return False


class ThreatDetector:
    """Evaluates HTTP/sensor events, assigns threat scores, and triggers containment."""

    def __init__(self, storage: RadarStorage) -> None:
        self.storage = storage
        self._error_buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def evaluate_http_event(
        self,
        *,
        ip: str,
        site: str = "local",
        method: str = "GET",
        path: str = "/",
        query: str = "",
        status_code: int = 200,
        user_agent: str = "",
        body_sample: str = "",
        canary_triggered: bool = False,
    ) -> Dict[str, Any]:
        """Inspect one HTTP request/log event, record findings, and return updated actor state."""
        decoded_target = unquote(f"{path}?{query}" if query else path)
        lower_path = unquote(path).lower()
        lower_ua = (user_agent or "").lower()
        combined_payload = f"{decoded_target}\n{unquote(body_sample or '')}"

        findings: List[Tuple[str, str, int, str]] = []

        # 1. Canary / Tripwire detection
        if canary_triggered or any(lower_path.startswith(cp) or cp in lower_path for cp in CANARY_PATHS):
            findings.append(("canary_tripwire", "critical", 70, f"Touched canary trap: {path}"))

        # 2. Scanner User-Agent detection
        matched_ua = next((ua for ua in SCANNER_UAS if ua in lower_ua), None)
        if matched_ua:
            findings.append(("scanner_ua", "high", 35, f"Known scanner user-agent: {matched_ua}"))

        # 3. Recon path detection
        if any(rp in lower_path for rp in RECON_PATHS):
            findings.append(("recon_probe", "medium", 20, f"Sensitive path probe: {path}"))

        # 4. Payload signatures
        for category, severity, delta, pattern in PAYLOAD_RULES:
            m = pattern.search(combined_payload)
            if m:
                findings.append((category, severity, delta, f"Matched pattern: {m.group(0)[:60]}"))

        # 5. Error-burst / fuzzing detection (401/403/404 velocity)
        if int(status_code) in (401, 403, 404):
            now = time.time()
            with self._lock:
                bucket = self._error_buckets[ip]
                bucket.append(now)
                cutoff = now - 60.0
                while bucket and bucket[0] < cutoff:
                    bucket.popleft()
                if len(bucket) == 10 or (len(bucket) > 10 and len(bucket) % 10 == 0):
                    findings.append(
                        ("burst_scan", "medium", 25, f"High error burst: {len(bucket)} err responses in 60s")
                    )
                if len(self._error_buckets) > 2000:
                    stale = [k for k, dq in self._error_buckets.items() if not dq or dq[-1] < cutoff]
                    for k in stale:
                        del self._error_buckets[k]

        self.storage.upsert_site(site, inc_events=1 if findings else 0)

        if not findings:
            actor = self.storage.get_actor(ip)
            return {
                "flagged": False,
                "ip": ip,
                "findings": [],
                "actor": actor,
                "recommended_action": actor["status"] if actor else "monitored",
            }

        actor_state: Optional[Dict[str, Any]] = None
        recorded_findings: List[Dict[str, Any]] = []
        payload_analysis = analyze_payload(combined_payload[:512])
        client_fp = fingerprint_http_client(user_agent=user_agent)
        for category, severity, delta, details in findings:
            actor_state = self.storage.record_threat_event(
                ip=ip,
                site=site,
                method=method,
                path=path,
                status_code=status_code,
                user_agent=user_agent,
                category=category,
                severity=severity,
                score_delta=delta,
                details=details,
                raw_sample=combined_payload[:512],
                window_seconds=settings.score_window_seconds,
            )
            recorded_findings.append(
                {
                    "category": category,
                    "severity": severity,
                    "score_delta": delta,
                    "details": details,
                    "payload_analysis": payload_analysis,
                    "client_fingerprint": client_fp,
                    "explanation": _fill_explanation(
                        category,
                        subject=ip,
                        target=f"{method} {path}",
                        user_agent=user_agent,
                        evidence=combined_payload[:160],
                        details=details,
                    ),
                }
            )

        recommended = self._recommend_action(ip, actor_state)
        return {
            "flagged": True,
            "ip": ip,
            "findings": recorded_findings,
            "actor": actor_state,
            "recommended_action": recommended,
        }

    def _recommend_action(self, ip: str, actor: Optional[Dict[str, Any]]) -> str:
        if not actor:
            return "monitored"
        if settings.is_allowlisted(ip) or actor.get("status") == "allowlisted":
            return "allowlisted"
        score = int(actor.get("score", 0))
        if score >= settings.ban_threshold:
            return "banned"
        if score >= settings.jail_threshold:
            return "jailed"
        if score >= settings.tarpit_threshold:
            return "tarpitted"
        return "monitored"
