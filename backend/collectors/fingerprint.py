"""Deep device, software, TLS/banner, and protocol-language fingerprinter for RADAR."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx


# Plain-language protocol & "languages spoken" catalog keyed by port or service name.
PROTOCOL_CATALOG: Dict[str, Dict[str, Any]] = {
    "22": {
        "protocol": "SSH (Secure Shell)",
        "language": "Encrypted terminal & SFTP command channel",
        "why_devices_speak_it": "Used by Linux servers, routers, NAS boxes, and Raspberry Pis for remote administration and file transfers.",
        "risk": "low-medium",
        "guidance": "Safe on LAN if key-based auth is enforced; avoid exposing port 22 directly to the public internet without fail2ban/allowlisting.",
    },
    "53": {
        "protocol": "DNS (Domain Name System)",
        "language": "Domain-to-IP address lookup queries (UDP/TCP)",
        "why_devices_speak_it": "Routers, Pi-hole, and local resolvers translate domain names like example.com into IP addresses.",
        "risk": "low",
        "guidance": "Expected on routers and DNS servers; unexpected port 53 listeners on workstations can indicate DNS tunneling or rogue resolvers.",
    },
    "80": {
        "protocol": "HTTP (Unencrypted Web)",
        "language": "Plaintext HTTP/1.1 requests & HTML/JSON",
        "why_devices_speak_it": "Web servers, printer status pages, router admin UIs, and IoT setup portals.",
        "risk": "medium",
        "guidance": "Traffic is unencrypted on the wire—avoid sending passwords over plain HTTP on untrusted networks.",
    },
    "443": {
        "protocol": "HTTPS (TLS-Encrypted Web)",
        "language": "TLS-encrypted HTTP/1.1, HTTP/2, or QUIC",
        "why_devices_speak_it": "Secure web dashboards, APIs, NAS portals, and modern device control planes.",
        "risk": "low",
        "guidance": "Check the TLS certificate issuer and expiry to confirm whether it is a valid CA cert or self-signed embedded device cert.",
    },
    "445": {
        "protocol": "SMB / CIFS (Windows File Sharing)",
        "language": "LAN file, folder, and printer sharing protocol",
        "why_devices_speak_it": "Windows PCs, Samba servers, and NAS devices sharing network folders.",
        "risk": "high",
        "guidance": "Common lateral-movement & ransomware target. Keep SMBv1 disabled and never expose port 445 to the internet.",
    },
    "548": {
        "protocol": "AFP (Apple Filing Protocol)",
        "language": "macOS / Time Machine network file sharing",
        "why_devices_speak_it": "Macs and NAS appliances offering Time Machine backups.",
        "risk": "medium",
        "guidance": "Legacy Apple file protocol; ensure strong user credentials or prefer SMB3.",
    },
    "554": {
        "protocol": "RTSP (Real-Time Streaming Protocol)",
        "language": "Live IP camera video/audio control stream",
        "why_devices_speak_it": "Security cameras, NVRs, and baby monitors streaming video feeds.",
        "risk": "high",
        "guidance": "Many cameras ship with default RTSP passwords. Isolate cameras on an IoT VLAN and require authentication.",
    },
    "1883": {
        "protocol": "MQTT (IoT Telemetry Bus)",
        "language": "Lightweight pub/sub sensor & smart-home messages",
        "why_devices_speak_it": "Home Assistant, Tasmota, ESP32 sensors, and smart switches publish state updates over MQTT.",
        "risk": "medium",
        "guidance": "Port 1883 is unencrypted. Require username/password auth and prefer MQTT over TLS (port 8883) for sensitive automations.",
    },
    "3306": {
        "protocol": "MySQL / MariaDB",
        "language": "SQL relational database wire protocol",
        "why_devices_speak_it": "Backend database server storing application data.",
        "risk": "high",
        "guidance": "Databases should bind to 127.0.0.1 or private backend subnets—never expose 3306 to untrusted networks.",
    },
    "3389": {
        "protocol": "RDP (Remote Desktop Protocol)",
        "language": "Encrypted Windows graphical desktop session",
        "why_devices_speak_it": "Windows machines accepting remote desktop logins.",
        "risk": "high",
        "guidance": "Heavily targeted by brute-force bots. Require NLA (Network Level Authentication) and VPN access.",
    },
    "5353": {
        "protocol": "mDNS / Bonjour (Multicast DNS)",
        "language": "Zero-config LAN service announcements (_http._tcp, _airplay._tcp)",
        "why_devices_speak_it": "Apple devices, printers, Chromecasts, and Linux Avahi hosts advertise their name and capabilities on the LAN.",
        "risk": "low",
        "guidance": "Normal LAN chatter; inspect TXT records to learn exact device model and firmware.",
    },
    "1900": {
        "protocol": "SSDP / UPnP",
        "language": "UDP multicast device discovery & XML capability descriptors",
        "why_devices_speak_it": "Smart TVs, speakers, game consoles, and routers announce their model and control URLs.",
        "risk": "medium",
        "guidance": "Disable UPnP IGD automatic port-forwarding on routers if you do not need apps opening firewall ports automatically.",
    },
    "5432": {
        "protocol": "PostgreSQL",
        "language": "PostgreSQL relational database wire protocol",
        "why_devices_speak_it": "Backend SQL database server.",
        "risk": "high",
        "guidance": "Keep bound to localhost or private app networks with strong SCRAM-SHA-256 authentication.",
    },
    "6379": {
        "protocol": "Redis",
        "language": "In-memory key-value cache & queue protocol (RESP)",
        "why_devices_speak_it": "Web apps and workers caching sessions and job queues.",
        "risk": "critical",
        "guidance": "Unauthenticated Redis exposed on 0.0.0.0 allows remote attackers to overwrite SSH keys or cron jobs. Bind to 127.0.0.1 and set requirepass.",
    },
    "8009": {
        "protocol": "Google Cast",
        "language": "Chromecast / Google Home media casting control",
        "why_devices_speak_it": "Chromecasts, Android TVs, and Google Nest speakers.",
        "risk": "low",
        "guidance": "Normal on home/media VLANs.",
    },
    "8080": {
        "protocol": "HTTP-Alt / Proxy / Management UI",
        "language": "Plaintext HTTP web interface or proxy",
        "why_devices_speak_it": "Dev servers, container dashboards, camera web UIs, or reverse proxies.",
        "risk": "medium",
        "guidance": "Verify what application is listening here and ensure it requires authentication.",
    },
    "9100": {
        "protocol": "JetDirect / RAW Printing",
        "language": "Raw PostScript/PCL print job stream",
        "why_devices_speak_it": "Network printers accepting direct print jobs.",
        "risk": "low-medium",
        "guidance": "Normal for printers on trusted LANs.",
    },
    "62078": {
        "protocol": "Apple lockdownd (iPhone/iPad Sync)",
        "language": "iOS Wi-Fi sync & pairing service",
        "why_devices_speak_it": "iPhones and iPads with Wi-Fi sync enabled.",
        "risk": "low",
        "guidance": "Strong indicator that the host is an Apple iOS device.",
    },
}

SERVICE_NAME_TO_PORT: Dict[str, str] = {
    "ssh": "22",
    "domain": "53",
    "dns": "53",
    "http": "80",
    "https": "443",
    "microsoft-ds": "445",
    "smb": "445",
    "afpovertcp": "548",
    "rtsp": "554",
    "mqtt": "1883",
    "mysql": "3306",
    "ms-wbt-server": "3389",
    "rdp": "3389",
    "mdns": "5353",
    "ssdp": "1900",
    "postgresql": "5432",
    "redis": "6379",
    "cast": "8009",
    "http-proxy": "8080",
    "jetdirect": "9100",
    "iphone-sync": "62078",
}


def explain_protocol(port: int | str, service: str = "") -> Dict[str, Any]:
    """Return plain-language protocol/language explanation for a port or service name."""
    p_str = str(port or "").strip()
    svc = (service or "").strip().lower()
    key = p_str if p_str in PROTOCOL_CATALOG else SERVICE_NAME_TO_PORT.get(svc, "")
    if key and key in PROTOCOL_CATALOG:
        return {"port": p_str, "service": service, **PROTOCOL_CATALOG[key]}
    return {
        "port": p_str,
        "service": service or "unknown",
        "protocol": f"{service.upper() or 'TCP/UDP'} (Port {p_str or '?'})",
        "language": f"Network service on port {p_str or '?'}",
        "why_devices_speak_it": "Custom or application-specific network service.",
        "risk": "info",
        "guidance": "Check which process or device owns this port and confirm it is intentionally exposed.",
    }


def _is_private_or_link_local_host(host: str) -> bool:
    try:
        addr = ipaddress.ip_address(host.strip("[]"))
        return addr.is_private or addr.is_link_local or addr.is_loopback
    except ValueError:
        return False


def fetch_ssdp_device_info(location_url: str, timeout: float = 1.5) -> Dict[str, str]:
    """Safely fetch and parse an SSDP XML device description from a local/LAN URL."""
    if not location_url:
        return {}
    parsed = urlparse(location_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return {}
    # SSRF guard: only fetch SSDP descriptors from private/LAN/loopback hosts
    if not _is_private_or_link_local_host(parsed.hostname):
        return {}
    try:
        resp = httpx.get(location_url, timeout=timeout, follow_redirects=False)
        if resp.status_code != 200 or not resp.text:
            return {}
        return parse_ssdp_device_xml(resp.text)
    except Exception:
        return {}


def parse_ssdp_device_xml(xml_text: str) -> Dict[str, str]:
    """Parse UPnP/SSDP device XML into manufacturer, modelName, friendlyName, and deviceType."""
    out: Dict[str, str] = {}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out
    wanted = ("friendlyName", "manufacturer", "modelName", "modelNumber", "deviceType", "serialNumber")
    for elem in root.iter():
        tag = elem.tag.split("}", 1)[-1]
        if tag in wanted and elem.text and tag not in out:
            out[tag] = elem.text.strip()
    return out


def probe_ssh_banner(ip: str, port: int = 22, timeout: float = 1.0) -> str:
    """Read the initial SSH version banner (e.g., SSH-2.0-OpenSSH_9.6p1)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            data = sock.recv(256)
            line = data.decode("utf-8", errors="replace").splitlines()[0].strip()
            return line if line.startswith("SSH-") else ""
    except Exception:
        return ""


def probe_tls_certificate(ip: str, port: int = 443, timeout: float = 1.5) -> Dict[str, Any]:
    """Inspect TLS certificate subject, issuer, SANs, and negotiated ALPN protocol."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=ip) as tls_sock:
                cert = tls_sock.getpeercert(binary_form=False) or {}
                alpn = tls_sock.selected_alpn_protocol() or ""
                subject = dict(x[0] for x in cert.get("subject", ()) if x)
                issuer = dict(x[0] for x in cert.get("issuer", ()) if x)
                sans = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"]
                return {
                    "subject_cn": subject.get("commonName", ""),
                    "issuer_cn": issuer.get("commonName", "") or issuer.get("organizationName", ""),
                    "sans": sans[:8],
                    "not_after": cert.get("notAfter", ""),
                    "alpn": alpn,
                    "tls_version": tls_sock.version() or "",
                }
    except Exception:
        return {}


def probe_http_banner(ip: str, port: int = 80, use_tls: bool = False, timeout: float = 1.5) -> Dict[str, str]:
    """Fetch HTTP Server, X-Powered-By, status code, and HTML <title> from a host port."""
    scheme = "https" if use_tls else "http"
    url = f"{scheme}://{ip}:{port}/"
    try:
        resp = httpx.get(url, timeout=timeout, verify=False, follow_redirects=False)
        title = ""
        m = re.search(r"<title[^>]*>(.*?)</title>", resp.text[:4096], re.I | re.S)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
        return {
            "status_code": str(resp.status_code),
            "server": resp.headers.get("server", ""),
            "powered_by": resp.headers.get("x-powered-by", ""),
            "title": title,
        }
    except Exception:
        return {}


def probe_service_banners(ip: str, open_ports: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Run lightweight, non-intrusive banner/TLS probes on discovered open ports."""
    banners: Dict[str, Any] = {}
    for p in open_ports[:12]:
        port = int(p.get("port") or 0)
        svc = str(p.get("service") or "").lower()
        if port == 22 or svc == "ssh":
            b = probe_ssh_banner(ip, port or 22)
            if b:
                banners[f"{port}/ssh"] = {"banner": b}
        elif port in (80, 8080, 8000, 8888) or svc in ("http", "http-proxy"):
            hb = probe_http_banner(ip, port, use_tls=False)
            if hb:
                banners[f"{port}/http"] = hb
        elif port in (443, 8443) or svc == "https":
            tls = probe_tls_certificate(ip, port)
            hb = probe_http_banner(ip, port, use_tls=True)
            if tls or hb:
                banners[f"{port}/https"] = {**hb, "tls": tls}
    return banners


def build_device_profile(
    *,
    ip: str,
    device_row: Optional[Dict[str, Any]] = None,
    scan_row: Optional[Dict[str, Any]] = None,
    mdns_info: Optional[Dict[str, Any]] = None,
    ssdp_info: Optional[Dict[str, Any]] = None,
    banners: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Combine OUI, mDNS, SSDP, Nmap, and banners into a plain-language device & software profile."""
    dev = device_row or {}
    scan = scan_row or {}
    ports = scan.get("ports") or []

    software: List[str] = []
    for p in ports:
        prod = str(p.get("product") or "").strip()
        ver = str(p.get("version") or "").strip()
        if prod:
            software.append(f"{prod} {ver}".strip())

    for key, b in (banners or {}).items():
        if isinstance(b, dict):
            if b.get("banner"):
                software.append(b["banner"])
            if b.get("server"):
                software.append(f"HTTP Server: {b['server']}")
            if b.get("powered_by"):
                software.append(f"Powered-By: {b['powered_by']}")
            if b.get("title"):
                software.append(f"Web Title: {b['title']}")

    if ssdp_info:
        model = " ".join(x for x in (ssdp_info.get("manufacturer", ""), ssdp_info.get("modelName", "")) if x).strip()
        if model:
            software.append(f"Hardware/Model: {model}")

    if mdns_info and mdns_info.get("services"):
        for s in mdns_info["services"][:5]:
            software.append(f"mDNS: {s}")

    # Deduplicate preserving order
    software = list(dict.fromkeys(software))

    languages = [explain_protocol(p.get("port", ""), p.get("service", "")) for p in ports]
    os_guess = scan.get("os_guess") or ""
    vendor = dev.get("vendor") or ""
    dtype = dev.get("device_type") or "unknown"

    summary_parts = []
    if vendor:
        summary_parts.append(f"Hardware vendor {vendor}")
    if dtype and dtype != "unknown":
        summary_parts.append(f"classified as {dtype}")
    if os_guess:
        summary_parts.append(f"running {os_guess}")
    if languages:
        proto_names = ", ".join(l["protocol"].split(" (")[0] for l in languages[:4])
        summary_parts.append(f"speaking {proto_names}")

    return {
        "ip": ip,
        "device_type": dtype,
        "vendor": vendor,
        "hostname": dev.get("label") or dev.get("hostname") or "",
        "os_guess": os_guess,
        "software_detected": software,
        "languages_spoken": languages,
        "banners": banners or {},
        "ssdp": ssdp_info or {},
        "summary": "; ".join(summary_parts) if summary_parts else "No deep fingerprint collected yet—run Nmap/Deep Probe to inspect services and languages.",
    }
