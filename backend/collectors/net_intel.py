"""Network & LAN Intelligence: DNS query log visibility and TLS certificate expiry monitor."""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import socket
import ssl
import subprocess
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

_DNSMASQ_QUERY_RE = re.compile(
    r"query\[(?P<qtype>[A-Z0-9]+)\]\s+(?P<domain>\S+)\s+from\s+(?P<client>[0-9a-fA-F:.]+)"
)
_SUSPICIOUS_TLDS = {"tk", "top", "zip", "mov", "gq", "cf", "ml", "ga"}


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def is_suspicious_domain(domain: str) -> Optional[str]:
    """Return a reason string if a queried domain looks DGA-like, punycode, or high-entropy."""
    d = (domain or "").strip().lower().rstrip(".")
    if not d or "." not in d:
        return None
    if d.endswith((".local", ".lan", ".arpa", ".home", ".internal")):
        return None
    labels = d.split(".")
    tld = labels[-1]
    if any(lbl.startswith("xn--") for lbl in labels):
        return "punycode/IDN domain"
    main_lbl = max(labels[:-1], key=len, default="")
    if len(main_lbl) >= 24:
        return f"unusually long label ({len(main_lbl)} chars)"
    if len(main_lbl) >= 12 and _shannon_entropy(main_lbl) >= 3.75:
        return "high-entropy / possible DGA"
    if tld in _SUSPICIOUS_TLDS and len(main_lbl) >= 10 and _shannon_entropy(main_lbl) >= 3.3:
        return f"high-entropy .{tld} domain"
    return None


def parse_dns_log_lines(lines: List[str]) -> Dict[str, Any]:
    """Parse Pi-hole/dnsmasq text logs or AdGuard Home JSONL query logs."""
    by_client: Dict[str, Counter] = defaultdict(Counter)
    domain_totals: Counter = Counter()
    suspicious: List[Dict[str, str]] = []
    seen_susp = set()
    total = 0

    for raw in lines:
        line = (raw or "").strip()
        if not line:
            continue
        domain = ""
        client = ""
        qtype = "A"
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                domain = str(obj.get("QH") or obj.get("question", {}).get("name") or "").strip().lower().rstrip(".")
                client = str(obj.get("IP") or obj.get("client") or "").strip()
                qtype = str(obj.get("QT") or "A")
            except Exception:
                continue
        else:
            m = _DNSMASQ_QUERY_RE.search(line)
            if not m:
                continue
            qtype = m.group("qtype")
            domain = m.group("domain").strip().lower().rstrip(".")
            client = m.group("client").strip()

        if not domain or not client:
            continue
        total += 1
        by_client[client][domain] += 1
        domain_totals[domain] += 1

        reason = is_suspicious_domain(domain)
        if reason and (client, domain) not in seen_susp:
            seen_susp.add((client, domain))
            suspicious.append({"client": client, "domain": domain, "qtype": qtype, "reason": reason})

    clients_out = {
        ip: [{"domain": dom, "count": cnt} for dom, cnt in ctr.most_common(10)]
        for ip, ctr in by_client.items()
    }
    return {
        "total_queries": total,
        "unique_domains": len(domain_totals),
        "top_domains": [{"domain": dom, "count": cnt} for dom, cnt in domain_totals.most_common(20)],
        "by_client": clients_out,
        "suspicious_queries": suspicious[:40],
        "collected_at": time.time(),
    }


_DEFAULT_DNS_LOGS = (
    "/var/log/pihole/pihole.log",
    "/var/log/pihole.log",
    "/opt/AdGuardHome/data/querylog.json",
    "/var/log/dnsmasq.log",
)


def _is_allowed_dns_log_path(cand: str) -> Optional[Path]:
    try:
        resolved = Path(cand).resolve()
    except OSError:
        return None
    allowed_exact = {Path(p).resolve() for p in _DEFAULT_DNS_LOGS}
    if resolved in allowed_exact:
        return resolved
    allowed_dirs = [Path("/var/log").resolve(), Path("/opt/AdGuardHome/data").resolve()]
    try:
        from backend.config import settings
        for p in getattr(settings, "log_tail_paths", ()):
            allowed_dirs.append(Path(p).resolve().parent)
    except Exception:
        pass
    for d in allowed_dirs:
        try:
            if resolved.is_relative_to(d):
                return resolved
        except ValueError:
            continue
    return None


def collect_dns_activity(log_path: Optional[str] = None, limit: int = 500) -> Dict[str, Any]:
    """Read recent DNS queries from Pi-hole, AdGuard Home, or dnsmasq logs if readable."""
    if log_path:
        allowed = _is_allowed_dns_log_path(log_path)
        if not allowed:
            return {
                "total_queries": 0,
                "unique_domains": 0,
                "top_domains": [],
                "by_client": {},
                "suspicious_queries": [],
                "source": "rejected (log_path outside allowed directories)",
                "collected_at": time.time(),
            }
        candidates = [str(allowed)]
    else:
        candidates = list(_DEFAULT_DNS_LOGS)
    for cand in candidates:
        if not cand:
            continue
        p = Path(cand)
        if p.exists() and p.is_file() and os.access(p, os.R_OK):
            try:
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]
                res = parse_dns_log_lines(lines)
                res["source"] = str(p)
                return res
            except OSError:
                continue
    return {
        "total_queries": 0,
        "unique_domains": 0,
        "top_domains": [],
        "by_client": {},
        "suspicious_queries": [],
        "source": "unavailable (no readable Pi-hole/AdGuard/dnsmasq log found)",
        "collected_at": time.time(),
    }


# ---------------- TLS Certificate Expiry & Posture Monitor ----------------

def _parse_target(raw: str) -> Optional[tuple[str, int]]:
    s = (raw or "").strip()
    if not s:
        return None
    if "://" in s:
        u = urlparse(s)
        host = u.hostname or ""
        port = u.port or (443 if u.scheme == "https" else 80)
        return (host, port) if host else None
    if s.startswith("["):
        end = s.find("]")
        if end == -1:
            return None
        host = s[1:end].strip()
        rest = s[end + 1 :].strip()
        if not host:
            return None
        if rest.startswith(":"):
            try:
                return host, int(rest[1:])
            except ValueError:
                return None
        return (host, 443) if not rest else None
    if s.count(":") == 1:
        host, port_s = s.rsplit(":", 1)
        try:
            return host.strip(), int(port_s)
        except ValueError:
            return None
    return s, 443


def inspect_tls_cert(host: str, port: int = 443, timeout: float = 3.0) -> Dict[str, Any]:
    """Connect over TLS and inspect certificate subject, issuer, SANs, and days remaining."""
    ctx = ssl.create_default_context()
    verified = True
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
    except ssl.SSLCertVerificationError:
        verified = False
        cert = {}
    except Exception as exc:
        return {"host": host, "port": port, "ok": False, "status": "error", "error": str(exc)}

    if not cert and not verified:
        # Fetch raw PEM & parse via openssl x509 if available
        try:
            pem = ssl.get_server_certificate((host, port), timeout=timeout)
            if shutil.which("openssl"):
                proc = subprocess.run(
                    ["openssl", "x509", "-noout", "-subject", "-issuer", "-enddate"],
                    input=pem,
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                if proc.returncode == 0:
                    info: Dict[str, str] = {}
                    for line in proc.stdout.splitlines():
                        if "=" in line:
                            k, v = line.split("=", 1)
                            info[k.strip().lower()] = v.strip()
                    end_str = info.get("notafter", "")
                    days_rem = None
                    if end_str:
                        try:
                            dt = datetime.strptime(end_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            days_rem = round((dt - datetime.now(timezone.utc)).total_seconds() / 86400, 1)
                        except ValueError:
                            pass
                    status = "untrusted"
                    if days_rem is not None and days_rem <= 0:
                        status = "expired"
                    return {
                        "host": host,
                        "port": port,
                        "ok": True,
                        "verified": False,
                        "subject": info.get("subject", ""),
                        "issuer": info.get("issuer", ""),
                        "not_after": end_str,
                        "days_remaining": days_rem,
                        "status": status,
                    }
        except Exception as exc:
            return {"host": host, "port": port, "ok": False, "status": "error", "error": str(exc)}
        return {"host": host, "port": port, "ok": True, "verified": False, "status": "untrusted"}

    subject = dict(x[0] for x in cert.get("subject", ()))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    not_after = cert.get("notAfter", "")
    days_rem = None
    if not_after:
        try:
            dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_rem = round((dt - datetime.now(timezone.utc)).total_seconds() / 86400, 1)
        except ValueError:
            pass
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]

    status = "ok"
    if days_rem is not None:
        if days_rem <= 0:
            status = "expired"
        elif days_rem <= 7:
            status = "critical"
        elif days_rem <= 14:
            status = "expiring_soon"

    return {
        "host": host,
        "port": port,
        "ok": True,
        "verified": verified,
        "subject": subject.get("commonName", ""),
        "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
        "not_after": not_after,
        "days_remaining": days_rem,
        "sans": sans[:8],
        "status": status,
    }


def check_tls_targets(targets: List[str]) -> List[Dict[str, Any]]:
    """Inspect multiple TLS targets concurrently."""
    parsed = [_parse_target(t) for t in targets]
    valid = [p for p in parsed if p is not None][:25]
    if not valid:
        return []
    with ThreadPoolExecutor(max_workers=min(8, len(valid))) as pool:
        return list(pool.map(lambda hp: inspect_tls_cert(hp[0], hp[1]), valid))
