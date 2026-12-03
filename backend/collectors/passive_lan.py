"""Passive and lightweight multi-protocol LAN discovery (SSDP/UPnP, NetBIOS, mDNS, IPv6 NDP, banner probe)."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import re
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple


_SSDP_LOCK = threading.Lock()
_SSDP_CACHE: Tuple[float, Dict[str, Dict[str, Any]]] = (0.0, {})
_SSDP_TTL = 45.0

_NBNS_LOCK = threading.Lock()
_NBNS_CACHE: Tuple[float, Dict[str, str]] = (0.0, {})
_NBNS_TTL = 180.0

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

# Common local device fingerprint ports for fast non-intrusive service probing
LAN_PROBE_PORTS: Tuple[Tuple[int, str], ...] = (
    (22, "ssh"),
    (80, "http"),
    (443, "https"),
    (445, "microsoft-ds"),
    (548, "afp"),
    (554, "rtsp"),
    (631, "ipp"),
    (1883, "mqtt"),
    (3389, "rdp"),
    (5000, "upnp-http"),
    (5900, "vnc"),
    (8008, "googlecast"),
    (8060, "roku-ecp"),
    (8080, "http-alt"),
    (8443, "https-alt"),
    (9100, "jetdirect"),
    (62078, "iphone-sync"),
)


def parse_ssdp_response(raw: str) -> Dict[str, str]:
    """Parse an SSDP M-SEARCH response packet into normalized headers."""
    headers: Dict[str, str] = {}
    for line in raw.splitlines()[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        headers[k.strip().lower()] = v.strip()
    return headers


def get_cached_ssdp_devices() -> Dict[str, Dict[str, Any]]:
    """Return currently cached SSDP device hints without blocking."""
    with _SSDP_LOCK:
        return _SSDP_CACHE[1]


def discover_ssdp_devices(timeout: float = 1.2, force: bool = False) -> Dict[str, Dict[str, Any]]:
    """Send a single multicast SSDP M-SEARCH to 239.255.255.250:1900 and collect UPnP device hints."""
    global _SSDP_CACHE
    now = time.time()
    with _SSDP_LOCK:
        if not force and _SSDP_CACHE[0] > now:
            return _SSDP_CACHE[1]

    found: Dict[str, Dict[str, Any]] = {}
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode("ascii")

    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(0.25)
        sock.sendto(msg, ("239.255.255.250", 1900))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            ip = addr[0]
            hdrs = parse_ssdp_response(data.decode("utf-8", errors="ignore"))
            entry = found.setdefault(ip, {"services": [], "server": "", "location": ""})
            if hdrs.get("server") and not entry["server"]:
                entry["server"] = hdrs["server"][:120]
            if hdrs.get("location") and not entry["location"]:
                entry["location"] = hdrs["location"][:180]
            for key in ("st", "usn"):
                val = hdrs.get(key, "")
                if val and val not in entry["services"] and len(entry["services"]) < 8:
                    entry["services"].append(val[:100])
    except OSError:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    with _SSDP_LOCK:
        _SSDP_CACHE = (time.time() + _SSDP_TTL, found)
    return found


def build_nbstat_query(tx_id: int = 0x1337) -> bytes:
    """Build a NetBIOS Node Status (NBSTAT) UDP request packet for port 137."""
    header = struct.pack(">HHHHHH", tx_id, 0x0000, 1, 0, 0, 0)
    # Encoded wildcard '*' (0x2A -> 'CK') + 15 spaces ('CA') + null terminator
    encoded_name = b"\x20CK" + b"CA" * 15 + b"\x00"
    question = encoded_name + struct.pack(">HH", 0x0021, 0x0001)
    return header + question


def parse_nbstat_response(packet: bytes) -> str:
    """Extract the primary NetBIOS machine name from a UDP 137 NBSTAT response."""
    if len(packet) < 36:
        return ""
    try:
        qdcount = struct.unpack(">H", packet[4:6])[0]
        ancount = struct.unpack(">H", packet[6:8])[0]
        if ancount < 1:
            return ""
        pos = 12
        for _ in range(qdcount):
            while pos < len(packet):
                length = packet[pos]
                if length == 0:
                    pos += 1
                    break
                if (length & 0xC0) == 0xC0:
                    pos += 2
                    break
                pos += 1 + length
            pos += 4
        if pos >= len(packet):
            return ""
        # Skip answer NAME
        if (packet[pos] & 0xC0) == 0xC0:
            pos += 2
        else:
            while pos < len(packet):
                length = packet[pos]
                if length == 0:
                    pos += 1
                    break
                pos += 1 + length
        if pos + 11 > len(packet):
            return ""
        # TYPE(2), CLASS(2), TTL(4), RDLENGTH(2), NUM_NAMES(1)
        num_names = packet[pos + 10]
        pos += 11
        fallback = ""
        for _ in range(min(num_names, 16)):
            if pos + 18 > len(packet):
                break
            raw_name = packet[pos : pos + 15].decode("ascii", errors="ignore").strip()
            suffix = packet[pos + 15]
            flags = struct.unpack(">H", packet[pos + 16 : pos + 18])[0]
            pos += 18
            is_group = bool(flags & 0x8000)
            if raw_name and not raw_name.startswith("__"):
                if suffix == 0x00 and not is_group:
                    return raw_name
                if not is_group and not fallback:
                    fallback = raw_name
        return fallback
    except Exception:
        return ""


def query_netbios_name(ip: str, timeout: float = 0.35) -> str:
    """Query UDP/137 NetBIOS name for a single IPv4 host, using a short TTL cache."""
    now = time.time()
    with _NBNS_LOCK:
        cached = _NBNS_CACHE[1].get(ip) if _NBNS_CACHE[0] > now else None
        if cached is not None:
            return cached

    name = ""
    sock: Optional[socket.socket] = None
    try:
        addr = ipaddress.ip_address(ip)
        if addr.version != 4:
            return ""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(build_nbstat_query(), (ip, 137))
        data, _ = sock.recvfrom(1024)
        name = parse_nbstat_response(data)
    except OSError:
        name = ""
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    with _NBNS_LOCK:
        if _NBNS_CACHE[0] <= now:
            _NBNS_CACHE_NEW: Dict[str, str] = {ip: name}
            globals()["_NBNS_CACHE"] = (now + _NBNS_TTL, _NBNS_CACHE_NEW)
        else:
            _NBNS_CACHE[1][ip] = name
    return name


def enrich_netbios_batch(ips: List[str], max_hosts: int = 24) -> Dict[str, str]:
    """Resolve NetBIOS names in parallel for a bounded list of hosts missing hostnames."""
    targets = [ip for ip in ips if ip][:max_hosts]
    if not targets:
        return {}
    out: Dict[str, str] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="radar-nbns") as pool:
        futs = {pool.submit(query_netbios_name, ip): ip for ip in targets}
        for fut in concurrent.futures.as_completed(futs, timeout=2.5):
            ip = futs[fut]
            try:
                res = fut.result()
                if res:
                    out[ip] = res
            except Exception:
                continue
    return out


def parse_ip6_neigh(raw: str) -> Dict[str, List[str]]:
    """Parse `ip -6 neigh show` output into MAC -> list of IPv6 addresses."""
    mac_to_v6: Dict[str, List[str]] = {}
    for line in raw.splitlines():
        parts = line.strip().split()
        if not parts or "lladdr" not in parts:
            continue
        v6 = parts[0].split("%", 1)[0]
        state = parts[-1]
        if state in ("FAILED", "INCOMPLETE"):
            continue
        idx = parts.index("lladdr")
        if idx + 1 >= len(parts):
            continue
        mac = parts[idx + 1].lower()
        lst = mac_to_v6.setdefault(mac, [])
        if v6 not in lst:
            lst.append(v6)
    return mac_to_v6


def collect_ipv6_neighbors_by_mac() -> Dict[str, List[str]]:
    """Collect active IPv6 neighbor addresses grouped by MAC address."""
    ip_bin = shutil.which("ip")
    if not ip_bin:
        return {}
    try:
        res = subprocess.run(
            [ip_bin, "-6", "neigh", "show"],
            capture_output=True,
            text=True,
            timeout=2.5,
            check=False,
        )
        return parse_ip6_neigh(res.stdout or "")
    except Exception:
        return {}


def _probe_single_port(ip: str, port: int, service: str, timeout: float = 0.45) -> Optional[Dict[str, Any]]:
    """Fast TCP connect + lightweight banner/TLS CN/HTTP title grab for LAN fingerprinting."""
    sock: Optional[socket.socket] = None
    try:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        if sock.connect_ex((ip, port)) != 0:
            return None

        product = ""
        extrainfo = ""
        if port == 22:
            try:
                banner = sock.recv(128).decode("utf-8", errors="ignore").strip()
                if banner:
                    product = banner[:60]
            except OSError:
                pass
        elif port in (80, 8008, 8060, 8080, 5000):
            try:
                sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode("ascii"))
                resp = sock.recv(512).decode("utf-8", errors="ignore")
                for line in resp.splitlines():
                    if line.lower().startswith("server:"):
                        product = line.split(":", 1)[1].strip()[:60]
                        break
            except OSError:
                pass
        elif port in (443, 8443):
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                    cert = ssock.getpeercert()
                    if cert:
                        subj = dict(x[0] for x in cert.get("subject", ()))
                        if subj.get("commonName"):
                            extrainfo = f"CN={subj['commonName'][:48]}"
                sock = None
            except Exception:
                pass

        return {
            "port": port,
            "proto": "tcp",
            "state": "open",
            "service": service,
            "product": product,
            "version": "",
            "extrainfo": extrainfo,
        }
    except OSError:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def quick_probe_lan_host(ip: str, timeout: float = 0.45) -> Dict[str, Any]:
    """Run a fast, non-intrusive TCP port + banner probe on classic LAN device ports."""
    try:
        addr = ipaddress.ip_address(ip.strip())
        if addr.is_multicast or addr.is_unspecified:
            return {"ok": False, "ip": ip, "ports": [], "error": "invalid target"}
        target = str(addr)
    except ValueError:
        return {"ok": False, "ip": ip, "ports": [], "error": "invalid IP"}

    open_ports: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(LAN_PROBE_PORTS), thread_name_prefix="radar-probe") as pool:
        futs = [pool.submit(_probe_single_port, target, p, svc, timeout) for p, svc in LAN_PROBE_PORTS]
        for fut in concurrent.futures.as_completed(futs, timeout=2.5):
            try:
                res = fut.result()
                if res:
                    open_ports.append(res)
            except Exception:
                continue

    open_ports.sort(key=lambda x: x["port"])
    summary_parts = [f"{p['port']}/tcp({p['service']})" for p in open_ports[:10]]
    return {
        "ok": True,
        "ip": target,
        "ports": open_ports,
        "raw_summary": ", ".join(summary_parts) if summary_parts else "no common LAN ports open",
    }
