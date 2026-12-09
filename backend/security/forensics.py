"""Web Defense & Forensics: custom YARA rule manager/tester and incident bundle export."""

from __future__ import annotations

import io
import json
import re
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.config import DATA_DIR
from backend.security.payload_decoder import analyze_payload

try:
    import yara  # type: ignore
except Exception:  # pragma: no cover
    yara = None  # type: ignore

YARA_RULES_DIR = DATA_DIR / "yara_rules"
_SAFE_RULE_NAME_RE = re.compile(r"[^a-zA-Z0-9_-]+")

DEFAULT_STARTER_RULE = """rule radar_webshell_or_sqli_lure
{
    meta:
        description = "Detects common webshell eval/exec or SQLi UNION SELECT patterns"
        severity = "high"
    strings:
        $php_eval = /eval\\s*\\(\\s*base64_decode/ nocase
        $sqli_union = /union\\s+(all\\s+)?select\\s+/ nocase
        $cmd_exec = /(curl|wget)\\s+https?:\\/\\/[^\\s]+\\s*\\|\\s*(sh|bash)/ nocase
    condition:
        any of them
}
"""


def _ensure_yara_dir() -> Path:
    YARA_RULES_DIR.mkdir(parents=True, exist_ok=True)
    starter = YARA_RULES_DIR / "starter.yar"
    if not any(YARA_RULES_DIR.glob("*.yar")):
        starter.write_text(DEFAULT_STARTER_RULE, encoding="utf-8")
    return YARA_RULES_DIR


def _sanitize_rule_name(name: str) -> str:
    clean = _SAFE_RULE_NAME_RE.sub("_", (name or "").strip()).strip("_")
    return clean[:64] or "custom_rule"


def list_yara_rules() -> Dict[str, Any]:
    """List saved custom YARA rules and whether yara-python is available."""
    d = _ensure_yara_dir()
    rules: List[Dict[str, Any]] = []
    for p in sorted(d.glob("*.yar")):
        try:
            src = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            src = ""
        rules.append({
            "name": p.stem,
            "filename": p.name,
            "size": len(src),
            "source": src,
            "updated_at": p.stat().st_mtime if p.exists() else 0.0,
        })
    return {"yara_available": yara is not None, "rules": rules}


def save_yara_rule(name: str, source: str) -> Dict[str, Any]:
    """Validate (compile) and save a custom YARA rule to data/yara_rules/."""
    if yara is None:
        return {"ok": False, "error": "yara-python is not installed"}
    src = (source or "").strip()
    if not src:
        return {"ok": False, "error": "YARA rule source cannot be empty"}
    try:
        yara.compile(source=src)
    except Exception as exc:
        return {"ok": False, "error": f"YARA compile error: {exc}"}

    clean_name = _sanitize_rule_name(name)
    d = _ensure_yara_dir()
    target = d / f"{clean_name}.yar"
    target.write_text(src + "\n", encoding="utf-8")
    return {"ok": True, "name": clean_name, "filename": target.name}


def delete_yara_rule(name: str) -> Dict[str, Any]:
    clean_name = _sanitize_rule_name(name)
    target = _ensure_yara_dir() / f"{clean_name}.yar"
    if target.exists():
        target.unlink()
        return {"ok": True, "deleted": clean_name}
    return {"ok": False, "error": "Rule not found"}


def test_yara_rule(sample_text: str, source: Optional[str] = None) -> Dict[str, Any]:
    """Compile either provided source or all saved rules and match against sample_text."""
    if yara is None:
        return {"ok": False, "error": "yara-python is not installed", "matches": []}

    payload_bytes = (sample_text or "").encode("utf-8", errors="replace")
    matches_out: List[Dict[str, Any]] = []

    try:
        if source and source.strip():
            compiled = yara.compile(source=source)
            for m in compiled.match(data=payload_bytes):
                matches_out.append({
                    "rule": m.rule,
                    "tags": list(m.tags),
                    "meta": dict(m.meta),
                })
        else:
            d = _ensure_yara_dir()
            files = {p.stem: str(p) for p in sorted(d.glob("*.yar"))}
            if not files:
                return {"ok": True, "matches": [], "rules_checked": 0}
            compiled = yara.compile(filepaths=files)
            for m in compiled.match(data=payload_bytes):
                matches_out.append({
                    "rule": m.rule,
                    "namespace": m.namespace,
                    "tags": list(m.tags),
                    "meta": dict(m.meta),
                })
    except Exception as exc:
        return {"ok": False, "error": f"YARA error: {exc}", "matches": []}

    return {"ok": True, "matches": matches_out, "match_count": len(matches_out)}


# ---------------- Incident Bundle Export ----------------

def build_incident_bundle_zip(
    ip: str,
    actor: Optional[Dict[str, Any]],
    events: List[Dict[str, Any]],
    honeypot_logs: List[Dict[str, Any]],
    report: Dict[str, Any],
    explanation: Dict[str, Any],
) -> bytes:
    """Package an actor's forensic evidence into an in-memory ZIP archive."""
    decoded_samples: List[Dict[str, Any]] = []
    for ev in events[:100]:
        raw = ev.get("raw_sample") or ev.get("path") or ""
        if raw:
            decoded_samples.append({
                "ts": ev.get("ts"),
                "category": ev.get("category"),
                "path": ev.get("path"),
                "decoded": analyze_payload(str(raw)),
            })

    summary_lines = [
        f"RADAR Incident Evidence Bundle — {ip}",
        f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}",
        f"Actor Status: {(actor or {}).get('status', 'unknown')} | Score: {(actor or {}).get('score', 0)}",
        f"Events Recorded: {len(events)} | Honeypot Hits: {len(honeypot_logs)}",
        "",
        "Contents:",
        "  - actor.json            : Actor score, status, tags, threat-intel",
        "  - threat_events.json    : Chronological web/network threat events",
        "  - decoded_payloads.json : Multi-layer decoded attack payloads",
        "  - honeypot_logs.json    : Decoy jail interactions",
        "  - abuse_report.json     : RDAP/AbuseIPDB enrichment & report text",
        "  - explanation.json      : Plain-English attack storyline",
    ]

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("README.txt", "\n".join(summary_lines) + "\n")
        zf.writestr("actor.json", json.dumps(actor or {"ip": ip}, indent=2, default=str))
        zf.writestr("threat_events.json", json.dumps(events, indent=2, default=str))
        zf.writestr("decoded_payloads.json", json.dumps(decoded_samples, indent=2, default=str))
        zf.writestr("honeypot_logs.json", json.dumps(honeypot_logs, indent=2, default=str))
        zf.writestr("abuse_report.json", json.dumps(report, indent=2, default=str))
        zf.writestr("explanation.json", json.dumps(explanation, indent=2, default=str))
    return buf.getvalue()
