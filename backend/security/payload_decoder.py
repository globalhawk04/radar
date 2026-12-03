"""Payload deobfuscation, syntax token annotation, client fingerprinting, and attack storyline narrator."""

from __future__ import annotations

import base64
import html
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote_plus


_HEX_ESCAPE_RE = re.compile(r"(?:\\x([0-9a-fA-F]{2}))+")
_B64_CANDIDATE_RE = re.compile(r"\b([A-Za-z0-9+/]{16,}={0,2})\b")

TOKEN_ANNOTATIONS: List[Tuple[str, re.Pattern[str], str]] = [
    (
        "UNION SELECT",
        re.compile(r"union\s+(all\s+)?select", re.I),
        "Combines the app's legitimate SQL query with an attacker-controlled SELECT to dump extra database tables.",
    ),
    (
        "SQL Tautology (' OR '1'='1)",
        re.compile(r"'\s*or\s*'1'\s*=\s*'1|'\s*or\s*1\s*=\s*1", re.I),
        "Forces a SQL WHERE condition to always evaluate TRUE, commonly used to bypass login checks.",
    ),
    (
        "SQL Timing Function (SLEEP/BENCHMARK)",
        re.compile(r"(sleep\(\d+\)|benchmark\()", re.I),
        "Tests for blind SQL injection by asking the database to pause for N seconds.",
    ),
    (
        "SQL Comment (-- / #)",
        re.compile(r"(--\s*$|/\*|\*/)", re.M),
        "Comments out the remainder of the developer's original SQL statement so injected syntax doesn't error.",
    ),
    (
        "JNDI / Log4Shell Lookup",
        re.compile(r"\$\{jndi:(ldap|rmi|dns|iiop)://", re.I),
        "Triggers vulnerable Java Log4j loggers to fetch and execute remote Java classes from an attacker's server.",
    ),
    (
        "SSTI Math Probe ({{7*7}})",
        re.compile(r"\{\{\s*7\s*\*\s*7\s*\}\}|\$\{\s*7\s*\*\s*7\s*\}"),
        "Probes whether a server template engine (Jinja2/Twig/Freemarker) evaluates expressions—returning '49' confirms RCE risk.",
    ),
    (
        "Shell Command Chaining",
        re.compile(r"(;\s*(cat|curl|wget|bash|sh|id|uname)\b|\$\((curl|wget|bash|sh)\b)", re.I),
        "Breaks out of a command argument to run arbitrary Linux shell commands on the host.",
    ),
    (
        "Directory Traversal (../)",
        re.compile(r"(\.\./|\.\.\\)+"),
        "Climbs up parent directories to escape the web root and access arbitrary host files.",
    ),
    (
        "Sensitive OS File (/etc/passwd)",
        re.compile(r"(/etc/passwd|/etc/shadow|/proc/self/environ)", re.I),
        "Classic Linux target used to verify arbitrary file read or harvest environment secrets.",
    ),
    (
        "Cloud Metadata SSRF (169.254.169.254)",
        re.compile(r"(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)", re.I),
        "Internal cloud link-local IP that serves IAM credentials and instance metadata to processes on the host.",
    ),
    (
        "XSS Script / Event Handler",
        re.compile(r"(<script\b|onerror\s*=|onload\s*=|javascript:alert\()", re.I),
        "Injects executable JavaScript into a web page to steal cookies or hijack visitor sessions.",
    ),
]


def _try_decode_b64_tokens(text: str) -> Optional[str]:
    changed = False
    out = text
    for m in _B64_CANDIDATE_RE.finditer(text):
        tok = m.group(1)
        if len(tok) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(tok, validate=True)
            decoded = raw.decode("utf-8")
            if decoded and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in decoded):
                out = out.replace(tok, decoded, 1)
                changed = True
        except Exception:
            continue
    return out if changed else None


def decode_payload_layers(raw_payload: str) -> Dict[str, Any]:
    """Iteratively decode URL, HTML entity, hex-escape, and Base64 layers in a payload."""
    original = (raw_payload or "").strip()
    if not original:
        return {"raw": "", "decoded": "", "layers": [], "was_obfuscated": False}

    current = original
    layers: List[str] = []

    for _ in range(3):
        unq = unquote_plus(current)
        if unq != current:
            layers.append("url_decode")
            current = unq
            continue
        break

    unesc = html.unescape(current)
    if unesc != current:
        layers.append("html_unescape")
        current = unesc

    def _hex_repl(match: re.Match[str]) -> str:
        try:
            return bytes.fromhex(match.group(0).replace("\\x", "")).decode("utf-8", errors="replace")
        except Exception:
            return match.group(0)

    hex_dec = _HEX_ESCAPE_RE.sub(_hex_repl, current)
    if hex_dec != current:
        layers.append("hex_decode")
        current = hex_dec

    b64_dec = _try_decode_b64_tokens(current)
    if b64_dec and b64_dec != current:
        layers.append("base64_decode")
        current = b64_dec

    return {
        "raw": original,
        "decoded": current,
        "layers": layers,
        "was_obfuscated": bool(layers),
    }


def annotate_payload_tokens(decoded_payload: str) -> List[Dict[str, str]]:
    """Highlight recognizable exploit tokens and explain what each token does."""
    if not decoded_payload:
        return []
    hits: List[Dict[str, str]] = []
    for label, pattern, meaning in TOKEN_ANNOTATIONS:
        m = pattern.search(decoded_payload)
        if m:
            hits.append(
                {
                    "token": label,
                    "matched": m.group(0)[:80],
                    "meaning": meaning,
                }
            )
    return hits


def analyze_payload(raw_payload: str) -> Dict[str, Any]:
    """Full payload deobfuscation + syntax token breakdown."""
    dec = decode_payload_layers(raw_payload)
    tokens = annotate_payload_tokens(dec["decoded"])
    return {**dec, "tokens": tokens}


def fingerprint_http_client(
    user_agent: str = "",
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Infer true HTTP client stack and detect likely User-Agent spoofing."""
    ua = (user_agent or "").strip()
    ua_l = ua.lower()
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}

    claimed_browser = any(tok in ua_l for tok in ("mozilla/5.0", "chrome/", "safari/", "firefox/", "edg/"))
    known_cli = next(
        (
            name
            for sig, name in (
                ("sqlmap", "sqlmap (SQLi automation)"),
                ("nikto", "Nikto (Web scanner)"),
                ("nuclei", "Nuclei (Template scanner)"),
                ("gobuster", "Gobuster (Dir brute-forcer)"),
                ("ffuf", "ffuf (Web fuzzer)"),
                ("python-requests", "Python requests"),
                ("python-httpx", "Python httpx"),
                ("aiohttp", "Python aiohttp"),
                ("go-http-client", "Go net/http"),
                ("curl/", "curl CLI"),
                ("wget/", "wget CLI"),
            )
            if sig in ua_l
        ),
        None,
    )

    spoof_signals: List[str] = []
    if claimed_browser and hdrs:
        if "accept-language" not in hdrs:
            spoof_signals.append("missing Accept-Language header")
        if not any(h.startswith("sec-fetch-") for h in hdrs):
            spoof_signals.append("missing Sec-Fetch-* browser headers")

    if known_cli:
        inferred = known_cli
        confidence = "high"
    elif claimed_browser and spoof_signals:
        inferred = "Automated script spoofing a browser User-Agent"
        confidence = "medium"
    elif claimed_browser:
        inferred = "Browser-like HTTP client"
        confidence = "medium" if hdrs else "low"
    elif not ua:
        inferred = "Empty User-Agent (custom script / raw socket)"
        confidence = "high"
    else:
        inferred = f"Custom client ({ua[:48]})"
        confidence = "low"

    return {
        "user_agent": ua or "(empty)",
        "inferred_client": inferred,
        "confidence": confidence,
        "spoofed_ua_suspected": bool(claimed_browser and spoof_signals),
        "signals": spoof_signals,
    }


def build_actor_storyline(
    actor: Dict[str, Any],
    events: Optional[List[Dict[str, Any]]] = None,
    honeypot_logs: Optional[List[Dict[str, Any]]] = None,
    enforcement_log: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Correlate an actor's events, honeypot hits, and containment actions into a chronological kill-chain."""
    ip = str(actor.get("ip") or "")
    timeline: List[Dict[str, Any]] = []

    for ev in events or []:
        if ev.get("ip") and ev.get("ip") != ip:
            continue
        timeline.append(
            {
                "ts": float(ev.get("ts") or 0),
                "stage": "Recon / Probe" if ev.get("category") in ("recon_probe", "scanner_ua", "burst_scan", "canary_tripwire") else "Exploitation Attempt",
                "kind": "threat_event",
                "summary": f"{ev.get('category')} on {ev.get('method', 'GET')} {ev.get('path', '/')} (+{ev.get('score_delta', 0)} pts)",
                "payload": analyze_payload(str(ev.get("raw_sample") or "")),
            }
        )

    for hp in honeypot_logs or []:
        if hp.get("ip") and hp.get("ip") != ip:
            continue
        timeline.append(
            {
                "ts": float(hp.get("ts") or 0),
                "stage": "Deception / Honeypot Jail",
                "kind": "honeypot_hit",
                "summary": f"Interacted with decoy '{hp.get('lure_hit')}' at {hp.get('method', 'GET')} {hp.get('path', '/')}",
                "payload": analyze_payload(str(hp.get("body_sample") or "")),
            }
        )

    for enf in enforcement_log or []:
        if enf.get("ip") and enf.get("ip") != ip:
            continue
        timeline.append(
            {
                "ts": float(enf.get("ts") or 0),
                "stage": "Containment",
                "kind": "enforcement",
                "summary": f"Action '{enf.get('action')}' ({enf.get('mode')}) — {enf.get('reason')}",
            }
        )

    timeline.sort(key=lambda item: item["ts"])
    stages = list(dict.fromkeys(item["stage"] for item in timeline))
    narrative = (
        f"Actor {ip} (score {actor.get('score', 0)}, status {actor.get('status', 'monitored')}) "
        f"progressed through {len(stages)} stage(s): {' -> '.join(stages)}."
        if stages
        else f"Actor {ip} is currently {actor.get('status', 'monitored')} with no recorded timeline steps."
    )

    return {
        "ip": ip,
        "status": actor.get("status", "monitored"),
        "score": int(actor.get("score") or 0),
        "stages": stages,
        "narrative": narrative,
        "steps": timeline,
    }
