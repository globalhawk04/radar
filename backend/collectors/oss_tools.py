"""Optional open-source tool integrations (Trivy, Suricata/Zeek EVE, YARA, tshark/tcpdump, p0f)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional


OSS_TOOL_CATALOG: List[Dict[str, str]] = [
    {
        "name": "nmap",
        "role": "Active port, service version (-sV), and LAN host discovery",
        "how_to_use": "Click 'Scan /24 LAN', 'Scan Both Now', or 'Run Nmap Service Scan' on any node in Network & LAN.",
        "why_important": "Reveals which ports and exact software versions each host exposes so you can spot unexpected services or outdated daemons.",
        "install_hint": "sudo apt install nmap",
    },
    {
        "name": "avahi-browse",
        "role": "mDNS / Bonjour LAN service & Apple/IoT capability discovery",
        "how_to_use": "Runs automatically during LAN sweeps or via 'mDNS + SSDP' in Network & LAN.",
        "why_important": "Identifies smart TVs, printers, Macs, iPhones, and IoT devices by the zero-config services they advertise.",
        "install_hint": "sudo apt install avahi-utils",
    },
    {
        "name": "arp-scan",
        "role": "Fast Layer-2 ARP LAN sweep with MAC vendor lookup",
        "how_to_use": "Click 'ARP Scan (L2)' or 'Scan Both Now' in Network & LAN.",
        "why_important": "Discovers quiet LAN devices that drop ICMP ping, and maps their hardware MAC address to an OUI manufacturer.",
        "install_hint": "sudo apt install arp-scan",
    },
    {
        "name": "tcpdump",
        "role": "Packet capture for passive traffic inspection",
        "how_to_use": "Click 'Passive Capture' in Network & LAN (requires CAP_NET_RAW or sudo).",
        "why_important": "Captures live packet headers without sending probes, letting you observe real-time LAN chatter and DNS/TLS peers.",
        "install_hint": "sudo apt install tcpdump",
    },
    {
        "name": "openssl",
        "role": "TLS certificate & cipher inspection",
        "how_to_use": "Used automatically by RADAR's Deep Device Profile when probing HTTPS ports.",
        "why_important": "Verifies certificate issuers, Subject Alternative Names (SANs), and expiration dates to spot self-signed or rogue services.",
        "install_hint": "sudo apt install openssl",
    },
    {
        "name": "tshark",
        "role": "Deep protocol dissection (DHCP OS, TLS JA3/SNI, DNS)",
        "how_to_use": "Used by 'Passive Capture' when installed to dissect live DNS, HTTP, and TLS SNI metadata.",
        "why_important": "Turns raw packets into structured protocol fields without decrypting TLS payloads.",
        "install_hint": "sudo apt install tshark",
    },
    {
        "name": "trivy",
        "role": "Docker container & image CVE vulnerability scanner",
        "how_to_use": "Click 'CVEs' on any container row in the Docker & Logs tab.",
        "why_important": "Detects known CVEs inside your container OS packages and libraries before attackers exploit them.",
        "install_hint": "https://aquasecurity.github.io/trivy/",
    },
    {
        "name": "suricata",
        "role": "IDS/IPS engine emitting EVE JSON alerts & TLS/HTTP/DNS logs",
        "how_to_use": "Stream Suricata eve.json lines into POST /api/tools/ingest-eve.",
        "why_important": "Provides signature-based deep packet inspection for malware C2, exploits, and policy violations.",
        "install_hint": "sudo apt install suricata",
    },
    {
        "name": "zeek",
        "role": "Network security monitor for conn/dns/ssl/http/ssh logs",
        "how_to_use": "Run Zeek on a span/mirror interface and forward JSON logs into RADAR.",
        "why_important": "Generates rich, structured transaction logs for every connection on the wire.",
        "install_hint": "https://zeek.org/",
    },
    {
        "name": "yara",
        "role": "Pattern-matching malware & webshell scanner for /tmp binaries",
        "how_to_use": "RADAR uses yara-python (installed in .venv) or the yara CLI to scan suspicious binaries.",
        "why_important": "Detects known malware families, cryptominers, and webshells dropped in /tmp or /dev/shm.",
        "install_hint": "sudo apt install yara (or yara-python in .venv)",
    },
    {
        "name": "p0f",
        "role": "Passive TCP/SYN OS & client fingerprinting",
        "how_to_use": "Run p0f alongside passive capture to identify OSes from TCP SYN signatures.",
        "why_important": "Identifies OSes passively without sending any active Nmap probes.",
        "install_hint": "sudo apt install p0f",
    },
]


def _has_yara_python() -> bool:
    try:
        import yara  # type: ignore  # noqa: F401
        return True
    except Exception:
        return False


def get_oss_tools_status() -> List[Dict[str, Any]]:
    """Report which optional open-source security & discovery tools are installed on this host."""
    out: List[Dict[str, Any]] = []
    for tool in OSS_TOOL_CATALOG:
        path = shutil.which(tool["name"])
        available = bool(path)
        if tool["name"] == "yara" and not available and _has_yara_python():
            available = True
            path = "yara-python (.venv)"
        out.append(
            {
                "name": tool["name"],
                "available": available,
                "path": path or "",
                "role": tool["role"],
                "how_to_use": tool["how_to_use"],
                "why_important": tool["why_important"],
                "install_hint": tool["install_hint"],
            }
        )
    return out


def parse_trivy_json(raw_json: str, image: str = "") -> Dict[str, Any]:
    """Summarize Trivy JSON vulnerability output by severity and top CVEs."""
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        return {"ok": False, "available": True, "image": image, "error": f"Invalid Trivy JSON: {exc}"}

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    top_cves: List[Dict[str, Any]] = []
    for result in data.get("Results", []) or []:
        for vuln in result.get("Vulnerabilities", []) or []:
            sev = str(vuln.get("Severity") or "UNKNOWN").upper()
            counts[sev] = counts.get(sev, 0) + 1
            if sev in ("CRITICAL", "HIGH") and len(top_cves) < 15:
                top_cves.append(
                    {
                        "id": vuln.get("VulnerabilityID", ""),
                        "pkg": vuln.get("PkgName", ""),
                        "installed": vuln.get("InstalledVersion", ""),
                        "fixed": vuln.get("FixedVersion", ""),
                        "severity": sev,
                        "title": (vuln.get("Title") or "")[:120],
                    }
                )
    return {
        "ok": True,
        "available": True,
        "image": image or data.get("ArtifactName", ""),
        "counts": counts,
        "total": sum(counts.values()),
        "top_cves": top_cves,
    }


def run_trivy_scan(image: str) -> Dict[str, Any]:
    """Scan a Docker image for CVEs using Trivy if installed."""
    trivy_bin = shutil.which("trivy")
    if not trivy_bin:
        return {
            "ok": False,
            "available": False,
            "image": image,
            "error": "Trivy is not installed. Install Trivy to enable container CVE scanning.",
            "install_hint": "https://aquasecurity.github.io/trivy/",
        }
    clean_image = (image or "").strip()
    if not clean_image or any(ch in clean_image for ch in (";", "&", "|", "`", "$")):
        return {"ok": False, "available": True, "image": image, "error": "Invalid container image name"}

    try:
        res = subprocess.run(
            [trivy_bin, "image", "--format", "json", "--quiet", clean_image],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if not (res.stdout or "").strip():
            return {"ok": False, "available": True, "image": clean_image, "error": (res.stderr or "Empty Trivy output").strip()}
        return parse_trivy_json(res.stdout, image=clean_image)
    except subprocess.TimeoutExpired:
        return {"ok": False, "available": True, "image": clean_image, "error": "Trivy scan timed out after 60s"}
    except Exception as exc:
        return {"ok": False, "available": True, "image": clean_image, "error": str(exc)}


def parse_suricata_eve_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse one Suricata EVE JSON line into a normalized RADAR alert/telemetry dict."""
    raw = (line or "").strip()
    if not raw:
        return None
    try:
        ev = json.loads(raw)
    except json.JSONDecodeError:
        return None

    ev_type = str(ev.get("event_type") or "")
    src_ip = str(ev.get("src_ip") or "")
    dest_ip = str(ev.get("dest_ip") or "")

    if ev_type == "alert":
        al = ev.get("alert") or {}
        sev_num = int(al.get("severity") or 3)
        sev = "critical" if sev_num == 1 else "high" if sev_num == 2 else "medium"
        return {
            "kind": "alert",
            "severity": sev,
            "category": "suricata_ids_alert",
            "src_ip": src_ip,
            "dest_ip": dest_ip,
            "signature": str(al.get("signature") or "Suricata IDS Alert"),
            "signature_category": str(al.get("category") or ""),
        }

    if ev_type == "tls":
        tls = ev.get("tls") or {}
        return {
            "kind": "tls_fingerprint",
            "src_ip": src_ip,
            "dest_ip": dest_ip,
            "sni": str(tls.get("sni") or ""),
            "ja3": str((tls.get("ja3") or {}).get("hash") or ""),
            "ja3s": str((tls.get("ja3s") or {}).get("hash") or ""),
            "version": str(tls.get("version") or ""),
        }

    if ev_type == "ssh":
        ssh = ev.get("ssh") or {}
        client = ssh.get("client") or {}
        return {
            "kind": "ssh_fingerprint",
            "src_ip": src_ip,
            "dest_ip": dest_ip,
            "software": str(client.get("software_version") or ""),
            "hassh": str((client.get("hassh") or {}).get("hash") or ""),
        }

    return None


def scan_path_with_yara(target_path: str, rules_path: Optional[str] = None) -> Dict[str, Any]:
    """Scan a file with `yara` CLI if installed."""
    yara_bin = shutil.which("yara")
    if not yara_bin:
        return {"ok": False, "available": False, "error": "yara is not installed", "matches": []}
    t_path = Path(target_path)
    if not t_path.exists() or not t_path.is_file():
        return {"ok": False, "available": True, "error": "Target file does not exist", "matches": []}
    if not rules_path or not Path(rules_path).exists():
        return {"ok": False, "available": True, "error": "YARA rules file not found", "matches": []}

    try:
        res = subprocess.run(
            [yara_bin, str(rules_path), str(t_path)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        matches = [line.strip().split(" ", 1)[0] for line in (res.stdout or "").splitlines() if line.strip()]
        return {"ok": True, "available": True, "matches": matches}
    except Exception as exc:
        return {"ok": False, "available": True, "error": str(exc), "matches": []}


def run_passive_capture(seconds: int = 4, max_packets: int = 40) -> Dict[str, Any]:
    """Run a brief non-intrusive passive capture using tshark or tcpdump if permitted."""
    dur = max(2, min(int(seconds), 10))
    tshark_bin = shutil.which("tshark")
    if tshark_bin:
        try:
            res = subprocess.run(
                [tshark_bin, "-a", f"duration:{dur}", "-c", str(max_packets), "-T", "fields", "-e", "ip.src", "-e", "ip.dst", "-e", "_ws.col.Protocol", "-e", "_ws.col.Info"],
                capture_output=True,
                text=True,
                timeout=dur + 4,
                check=False,
            )
            lines = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
            if res.returncode == 0 or lines:
                return {"ok": True, "tool": "tshark", "count": len(lines), "samples": lines[:25]}
            return {"ok": False, "tool": "tshark", "error": (res.stderr or "Permission denied (needs CAP_NET_RAW or sudo)").strip(), "samples": []}
        except Exception as exc:
            return {"ok": False, "tool": "tshark", "error": str(exc), "samples": []}

    tcpdump_bin = shutil.which("tcpdump")
    if tcpdump_bin:
        try:
            res = subprocess.run(
                [tcpdump_bin, "-nn", "-c", str(max_packets), "-l"],
                capture_output=True,
                text=True,
                timeout=dur + 2,
                check=False,
            )
            lines = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
            if lines:
                return {"ok": True, "tool": "tcpdump", "count": len(lines), "samples": lines[:25]}
            err = (res.stderr or "Capture requires CAP_NET_RAW or sudo").strip()
            return {"ok": False, "tool": "tcpdump", "error": err, "samples": []}
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
            return {"ok": bool(lines), "tool": "tcpdump", "count": len(lines), "samples": lines[:25], "error": "" if lines else "No packets captured in window"}
        except Exception as exc:
            return {"ok": False, "tool": "tcpdump", "error": str(exc), "samples": []}

    return {"ok": False, "tool": "none", "error": "Neither tshark nor tcpdump is installed", "samples": []}
