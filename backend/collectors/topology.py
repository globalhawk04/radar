"""Offline OUI vendor lookup, gateway/route mapping, nmap host profiling, and topology builder."""

from __future__ import annotations

import functools
import ipaddress
import json
import re
import shutil
import socket
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.collectors.passive_lan import (
    collect_ipv6_neighbors_by_mac,
    discover_ssdp_devices,
    enrich_netbios_batch,
    get_cached_ssdp_devices,
)
from backend.collectors.router_sync import collect_router_lease_map
from backend.config import settings


OUI_CANDIDATE_PATHS = (
    Path("/usr/share/ieee-data/oui.txt"),
    Path("/usr/share/arp-scan/ieee-oui.txt"),
    Path("/usr/share/nmap/nmap-mac-prefixes"),
)

_ARP_LINE_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F:]{17})\s*(.*)$")

_RDNS_LOCK = threading.Lock()
_RDNS_CACHE: Dict[str, tuple[float, str]] = {}
_RDNS_PENDING: set[str] = set()
_RDNS_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="radar-rdns")
_RDNS_TTL = 300.0

_MDNS_LOCK = threading.Lock()
_MDNS_CACHE: tuple[float, Dict[str, Dict[str, Any]]] = (0.0, {})
_MDNS_TTL = 45.0


def parse_nmap_mac_prefixes(text: str) -> Dict[str, str]:
    """Parse nmap-mac-prefixes text (`002272 Vendor Name`) into a 6-hex-char uppercase map."""
    table: Dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2 and len(parts[0]) == 6:
            table[parts[0].upper()] = parts[1].strip()
    return table


def parse_ieee_oui_txt(text: str) -> Dict[str, str]:
    """Parse ieee-data oui.txt (`00-22-72   (hex)   Vendor Name`) into a 6-hex-char uppercase map."""
    table: Dict[str, str] = {}
    for line in text.splitlines():
        if "(hex)" not in line:
            continue
        parts = line.split("(hex)", 1)
        prefix = parts[0].strip().replace("-", "").replace(":", "").upper()
        vendor = parts[1].strip()
        if len(prefix) == 6 and vendor:
            table[prefix] = vendor
    return table


@functools.lru_cache(maxsize=1)
def load_oui_table() -> Dict[str, str]:
    """Load and merge all available local offline OUI vendor tables once per process."""
    merged: Dict[str, str] = {}
    for path in OUI_CANDIDATE_PATHS:
        if not path.exists():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
            if "nmap-mac-prefixes" in path.name:
                parsed = parse_nmap_mac_prefixes(text)
            else:
                parsed = parse_ieee_oui_txt(text)
            if parsed:
                merged.update(parsed)
        except OSError:
            continue
    return merged


def lookup_mac_vendor(mac: str, oui_table: Optional[Dict[str, str]] = None) -> str:
    """Resolve a MAC address to its hardware vendor or randomized/local-MAC hint."""
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac or "").upper()
    if len(cleaned) < 6:
        return ""
    prefix = cleaned[:6]
    table = oui_table if oui_table is not None else load_oui_table()
    vendor = table.get(prefix, "")
    if vendor:
        return vendor
    try:
        first_byte = int(prefix[:2], 16)
        if first_byte & 0x02:
            return "Private / Randomized MAC"
    except ValueError:
        pass
    return ""


def _read_etc_hosts() -> Dict[str, str]:
    hosts: Dict[str, str] = {}
    path = Path("/etc/hosts")
    if not path.exists():
        return hosts
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) >= 2:
                hosts.setdefault(parts[0], parts[1])
    except OSError:
        pass
    return hosts


def _bg_resolve_ptr(ip: str) -> None:
    name = ""
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        name = host or ""
    except Exception:
        name = ""
    with _RDNS_LOCK:
        _RDNS_CACHE[ip] = (time.time() + _RDNS_TTL, name)
        _RDNS_PENDING.discard(ip)


def resolve_hostname_fast(ip: str) -> str:
    """Return cached rDNS / /etc/hosts hostname without blocking the telemetry loop."""
    if not ip:
        return ""
    etc_hosts = _read_etc_hosts()
    if ip in etc_hosts:
        return etc_hosts[ip]
    now = time.time()
    with _RDNS_LOCK:
        cached = _RDNS_CACHE.get(ip)
        if cached and cached[0] > now:
            return cached[1]
        if ip not in _RDNS_PENDING:
            _RDNS_PENDING.add(ip)
            _RDNS_POOL.submit(_bg_resolve_ptr, ip)
        return cached[1] if cached else ""


def parse_avahi_browse(raw: str) -> Dict[str, Dict[str, Any]]:
    """Parse `avahi-browse -atrp` output into IP -> {hostname, services}."""
    info: Dict[str, Dict[str, Any]] = {}
    for line in raw.splitlines():
        if not line.startswith("="):
            continue
        parts = line.split(";")
        if len(parts) < 9:
            continue
        svc_type = parts[4].strip()
        hostname = parts[6].strip().rstrip(".")
        ip = parts[7].strip()
        if not ip:
            continue
        entry = info.setdefault(ip, {"hostname": "", "services": []})
        if hostname and not entry["hostname"]:
            entry["hostname"] = hostname
        if svc_type and svc_type not in entry["services"]:
            entry["services"].append(svc_type)
    return info


def collect_mdns_cache(force: bool = False) -> Dict[str, Dict[str, Any]]:
    """Return cached mDNS/Bonjour hostnames & service types without stalling snapshots."""
    global _MDNS_CACHE
    now = time.time()
    with _MDNS_LOCK:
        if not force and _MDNS_CACHE[0] > now:
            return _MDNS_CACHE[1]
    avahi_bin = shutil.which("avahi-browse")
    if not avahi_bin:
        return {}
    parsed: Dict[str, Dict[str, Any]] = {}
    try:
        res = subprocess.run(
            [avahi_bin, "-atrp"],
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
        if res.stdout:
            parsed = parse_avahi_browse(res.stdout)
    except Exception:
        parsed = {}
    with _MDNS_LOCK:
        _MDNS_CACHE = (time.time() + _MDNS_TTL, parsed)
    return parsed


def classify_device_type(
    *,
    ip: str = "",
    mac: str = "",
    vendor: str = "",
    hostname: str = "",
    label: str = "",
    is_gateway: bool = False,
    ports: Optional[List[Dict[str, Any]]] = None,
    mdns_services: Optional[List[str]] = None,
    ssdp_info: Optional[Dict[str, Any]] = None,
) -> str:
    """Classify a LAN device into router, pc, phone, tv, iot, printer, network, or unknown."""
    if is_gateway:
        return "router"

    name_blob = f"{label} {hostname}".lower()
    vendor_l = (vendor or "").lower()
    ssdp_blob = ""
    if ssdp_info:
        ssdp_blob = (
            f"{ssdp_info.get('server', '')} "
            f"{ssdp_info.get('st', '')} "
            f"{ssdp_info.get('usn', '')} "
            f"{' '.join(ssdp_info.get('services', []))}"
        ).lower()
    svcs = f"{' '.join(mdns_services or [])} {ssdp_blob}".lower()
    open_ports = {int(p.get("port", 0)) for p in (ports or []) if p.get("port")}
    port_svcs = " ".join(
        f"{p.get('service', '')} {p.get('product', '')}".lower() for p in (ports or [])
    )

    # 1. Explicit name/hostname rules (highest confidence)
    tv_kw = ("tv", "bravia", "roku", "firetv", "fire-tv", "appletv", "apple-tv", "chromecast", "shield", "webos", "tizen", "sonos", "xbox", "playstation", "ps5", "nintendo", "soundbar")
    phone_kw = ("iphone", "ipad", "galaxy", "pixel", "oneplus", "redmi", "xiaomi", "moto", "android", "phone", "mobile")
    printer_kw = ("printer", "laserjet", "officejet", "deskjet", "epson", "brother", "canon", "ricoh", "xerox", "print")
    iot_kw = ("esp", "tasmota", "shelly", "sonoff", "tuya", "hue", "nest", "ring", "wyze", "echo", "alexa", "smart", "plug", "bulb", "thermostat", "cam", "sensor", "iot", "raspberry", "rpi", "homeassistant", "wemo", "kasa")
    pc_kw = ("pc", "desktop", "laptop", "macbook", "imac", "mac-mini", "macpro", "thinkpad", "surface", "workstation", "ubuntu", "fedora", "pop-os", "debian", "linux", "windows", "nas", "synology", "proxmox", "server")
    net_kw = ("router", "gateway", "switch", "unifi", "ubiquiti", "mikrotik", "openwrt", "pfsense", "opnsense", "modem", "ap-")

    if any(k in name_blob for k in tv_kw):
        return "tv"
    if any(k in name_blob for k in phone_kw):
        return "phone"
    if any(k in name_blob for k in printer_kw):
        return "printer"
    if any(k in name_blob for k in iot_kw):
        return "iot"
    if any(k in name_blob for k in pc_kw):
        return "pc"
    if any(k in name_blob for k in net_kw):
        return "network"

    # 2. Open ports, mDNS & SSDP service fingerprints
    if 62078 in open_ports or "_companion-link" in svcs:
        return "phone"
    if open_ports & {8008, 8009, 8060, 7000, 9080} or any(s in svcs for s in ("_googlecast", "_airplay", "_raop", "_roku", "roku", "_spotify-connect", "dial-multiscreen", "mediarenderer", "sonos")):
        return "tv"
    if open_ports & {9100, 631, 515} or any(s in svcs for s in ("_ipp", "_printer", "_pdl-datastream", "printbasic")):
        return "printer"
    if open_ports & {1883, 8883, 5683, 554} or any(s in svcs for s in ("_hap", "_mqtt", "_matter", "smart", "hue", "wemo", "belkin")):
        return "iot"
    if any(s in svcs for s in ("internetgatewaydevice", "wanipconnection", "wandevice")):
        return "network"
    if open_ports & {22, 3389, 445, 5900} or any(s in svcs for s in ("_smb", "_ssh", "_rdp", "_rfb", "_workstation")) or any(s in port_svcs for s in ("openssh", "microsoft-ds", "ms-wbt-server", "vnc")):
        return "pc"

    # 3. OUI Vendor heuristics
    if any(v in vendor_l for v in ("roku", "sonos", "vizio", "lg electronics", "hisense", "tcl")):
        return "tv"
    if any(v in vendor_l for v in ("espressif", "tuya", "shelly", "signify", "philips lighting", "ring", "belkin", "ewelink", "raspberry pi", "amazon")):
        return "iot"
    if any(v in vendor_l for v in ("brother", "seiko epson", "canon", "lexmark", "zebra")):
        return "printer"
    if any(v in vendor_l for v in ("cisco", "aruba", "ubiquiti", "juniper", "mikrotik", "netgear", "tp-link", "d-link", "linksys", "ruckus", "fortinet", "palo alto", "extreme networks")):
        return "network"
    if any(v in vendor_l for v in ("apple", "samsung", "google", "motorola", "oneplus", "xiaomi", "realme", "oppo", "vivo", "private / randomized mac")):
        return "phone"
    if any(v in vendor_l for v in ("intel", "dell", "lenovo", "asustek", "asus", "msi", "gigabyte", "hewlett packard", "hp inc", "microsoft", "framework", "acer", "super micro")):
        return "pc"

    return "unknown"


def parse_default_routes(raw_json: str) -> List[Dict[str, Any]]:
    """Parse `ip -4 -j route show default` output into gateway descriptors."""
    try:
        items = json.loads(raw_json or "[]")
    except json.JSONDecodeError:
        return []
    gateways: List[Dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in items:
        gw = str(item.get("gateway") or "").strip()
        dev = str(item.get("dev") or "").strip()
        if not gw or (gw, dev) in seen:
            continue
        seen.add((gw, dev))
        gateways.append(
            {
                "ip": gw,
                "iface": dev,
                "protocol": str(item.get("protocol") or ""),
                "metric": int(item.get("metric") or 0),
            }
        )
    return gateways


def parse_ip_addr_json(raw_json: str) -> List[Dict[str, Any]]:
    """Parse `ip -4 -j addr show up` output into host interface records."""
    try:
        items = json.loads(raw_json or "[]")
    except json.JSONDecodeError:
        return []
    interfaces: List[Dict[str, Any]] = []
    for item in items:
        ifname = str(item.get("ifname") or "")
        if not ifname or ifname == "lo":
            continue
        is_docker = ifname.startswith(("docker", "br-"))
        is_veth = ifname.startswith("veth")
        if is_veth:
            continue
        addrs = []
        for a in item.get("addr_info") or []:
            if a.get("family") == "inet" and a.get("local"):
                addrs.append(f"{a['local']}/{a.get('prefixlen', 24)}")
        if addrs:
            interfaces.append(
                {
                    "ifname": ifname,
                    "operstate": str(item.get("operstate") or ""),
                    "mac": str(item.get("address") or "").lower(),
                    "addresses": addrs,
                    "primary_ip": addrs[0].split("/", 1)[0],
                    "is_docker_bridge": is_docker,
                }
            )
    return interfaces


def detect_current_ssid(iface: str = "") -> str:
    """Best-effort current Wi-Fi SSID for `iface` (or any active Wi-Fi link).

    Returns '' on wired connections, unknown interfaces, or when neither
    `iw` nor `iwgetid` is installed — never raises.
    """
    iw_bin = shutil.which("iw")
    if iw_bin and iface:
        try:
            r = subprocess.run([iw_bin, "dev", iface, "link"], capture_output=True, text=True, timeout=2, check=False)
            if r.returncode == 0:
                m = re.search(r"^\s*SSID:\s*(.+)$", r.stdout, re.MULTILINE)
                if m:
                    return m.group(1).strip()[:64]
        except Exception:
            pass
    iwgetid_bin = shutil.which("iwgetid")
    if iwgetid_bin:
        try:
            args = [iwgetid_bin, "-r"] + ([iface] if iface else [])
            r = subprocess.run(args, capture_output=True, text=True, timeout=2, check=False)
            if r.returncode == 0 and r.stdout.strip():
                return r.stdout.strip()[:64]
        except Exception:
            pass
    return ""


def collect_host_network_context() -> Dict[str, Any]:
    """Collect default gateways, active host interfaces, and hostname."""
    ip_bin = shutil.which("ip")
    hostname = socket.gethostname()
    gateways: List[Dict[str, Any]] = []
    interfaces: List[Dict[str, Any]] = []
    if ip_bin:
        try:
            r_gw = subprocess.run(
                [ip_bin, "-4", "-j", "route", "show", "default"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if r_gw.returncode == 0:
                gateways = parse_default_routes(r_gw.stdout)
        except Exception:
            pass
        try:
            r_if = subprocess.run(
                [ip_bin, "-4", "-j", "addr", "show", "up"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if r_if.returncode == 0:
                interfaces = parse_ip_addr_json(r_if.stdout)
        except Exception:
            pass
    return {
        "hostname": hostname,
        "gateways": gateways,
        "interfaces": interfaces,
    }


def parse_nmap_xml(xml_text: str) -> Dict[str, Any]:
    """Parse `nmap -oX -` XML output into structured host, port, and service details."""
    if not xml_text or not xml_text.strip():
        return {"ok": False, "error": "empty nmap output", "ports": []}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return {"ok": False, "error": f"xml parse error: {exc}", "ports": []}

    host_el = root.find("host")
    if host_el is None:
        return {"ok": True, "ip": "", "status": "down", "hostname": "", "mac": "", "vendor": "", "ports": [], "os_guess": ""}

    status_el = host_el.find("status")
    status = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"

    ip = ""
    mac = ""
    vendor = ""
    for addr in host_el.findall("address"):
        atype = addr.attrib.get("addrtype", "")
        if atype in ("ipv4", "ipv6") and not ip:
            ip = addr.attrib.get("addr", "")
        elif atype == "mac":
            mac = addr.attrib.get("addr", "").lower()
            vendor = addr.attrib.get("vendor", "") or vendor

    if mac and not vendor:
        vendor = lookup_mac_vendor(mac)

    hostname = ""
    hostnames_el = host_el.find("hostnames")
    if hostnames_el is not None:
        hn = hostnames_el.find("hostname")
        if hn is not None:
            hostname = hn.attrib.get("name", "")

    ports: List[Dict[str, Any]] = []
    ports_el = host_el.find("ports")
    if ports_el is not None:
        for p in ports_el.findall("port"):
            state_el = p.find("state")
            p_state = state_el.attrib.get("state", "") if state_el is not None else ""
            if p_state not in ("open", "open|filtered"):
                continue
            svc = p.find("service")
            ports.append(
                {
                    "port": int(p.attrib.get("portid", 0)),
                    "proto": p.attrib.get("protocol", "tcp"),
                    "state": p_state,
                    "service": svc.attrib.get("name", "") if svc is not None else "",
                    "product": svc.attrib.get("product", "") if svc is not None else "",
                    "version": svc.attrib.get("version", "") if svc is not None else "",
                    "extrainfo": svc.attrib.get("extrainfo", "") if svc is not None else "",
                }
            )

    os_guess = ""
    os_el = host_el.find("os")
    if os_el is not None:
        osmatch = os_el.find("osmatch")
        if osmatch is not None:
            os_guess = osmatch.attrib.get("name", "")

    summary_parts = [f"{p['port']}/{p['proto']}({p['service'] or '?'})" for p in ports[:10]]
    return {
        "ok": True,
        "ip": ip,
        "status": status,
        "hostname": hostname,
        "mac": mac,
        "vendor": vendor,
        "ports": ports,
        "os_guess": os_guess,
        "raw_summary": ", ".join(summary_parts) if summary_parts else "no open ports in top scan",
    }


def parse_nmap_ping_xml(xml_text: str) -> List[Dict[str, Any]]:
    """Parse `nmap -sn -oX -` XML output so L3-responsive hosts without ARP MACs are also captured."""
    if not xml_text or not xml_text.strip():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []

    hosts: List[Dict[str, Any]] = []
    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        if status_el is None or status_el.attrib.get("state") != "up":
            continue
        ip = ""
        mac = ""
        vendor = ""
        for addr in host_el.findall("address"):
            atype = addr.attrib.get("addrtype", "")
            if atype in ("ipv4", "ipv6") and not ip:
                ip = addr.attrib.get("addr", "")
            elif atype == "mac":
                mac = addr.attrib.get("addr", "").lower()
                vendor = addr.attrib.get("vendor", "") or vendor
        if not ip:
            continue
        if mac and not vendor:
            vendor = lookup_mac_vendor(mac)
        hostname = ""
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            hn = hostnames_el.find("hostname")
            if hn is not None:
                hostname = hn.attrib.get("name", "")
        hosts.append(
            {
                "ip": ip,
                "mac": mac,
                "vendor": vendor,
                "hostname": hostname,
                "state": "REACHABLE",
            }
        )
    return hosts


def scan_host_ports(ip: str, top_ports: int = 100) -> Dict[str, Any]:
    """Run an on-demand non-privileged TCP connect & service version scan against a target IP."""
    try:
        addr = ipaddress.ip_address(ip.strip())
        if addr.is_multicast or addr.is_unspecified:
            return {"ok": False, "error": "refusing to scan multicast or unspecified address", "ports": []}
        target_ip = str(addr)
    except ValueError:
        return {"ok": False, "error": f"invalid IP address: {ip}", "ports": []}

    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        return {"ok": False, "error": "nmap is not installed", "ports": []}

    top_ports = max(10, min(int(top_ports), 1000))
    cmd = [
        nmap_bin,
        "-sT",
        "-sV",
        "-T4",
        "--top-ports",
        str(top_ports),
        "--host-timeout",
        "20s",
        "--max-retries",
        "2",
        "-oX",
        "-",
        target_ip,
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=25, check=False)
        parsed = parse_nmap_xml(res.stdout or "")
        if not parsed.get("ip"):
            parsed["ip"] = target_ip
        if not parsed.get("hostname"):
            parsed["hostname"] = resolve_hostname_fast(target_ip)
        if not parsed.get("ok") and res.stderr:
            parsed["error"] = res.stderr.strip()
        return parsed
    except subprocess.TimeoutExpired:
        return {"ok": False, "ip": target_ip, "error": "nmap host scan timed out after 25s", "ports": []}
    except Exception as exc:
        return {"ok": False, "ip": target_ip, "error": str(exc), "ports": []}


def parse_arp_scan_output(raw: str) -> List[Dict[str, Any]]:
    """Parse `arp-scan` tabular output (`IP<tab>MAC<tab>Vendor`) into neighbor entries."""
    devices: List[Dict[str, Any]] = []
    for line in raw.splitlines():
        m = _ARP_LINE_RE.match(line.strip())
        if not m:
            continue
        ip, mac, vendor = m.group(1), m.group(2).lower(), m.group(3).strip()
        if not vendor or vendor.startswith("(Unknown"):
            vendor = lookup_mac_vendor(mac)
        devices.append(
            {
                "ip": ip,
                "mac": mac,
                "vendor": vendor,
                "state": "REACHABLE",
            }
        )
    return devices


def _derive_safe_arp_target(ctx: Dict[str, Any], target_iface: Optional[str]) -> Optional[str]:
    """Cap arp-scan target to at most a /24 around the local IP so large subnets (/14) are never flooded."""
    for item in ctx.get("interfaces", []):
        if item.get("is_docker_bridge"):
            continue
        if target_iface and item.get("ifname") != target_iface:
            continue
        for cidr_str in item.get("addresses", []):
            try:
                iface_obj = ipaddress.ip_interface(cidr_str)
                if iface_obj.ip.version == 4 and not iface_obj.ip.is_loopback:
                    eff_prefix = max(24, iface_obj.network.prefixlen)
                    return str(ipaddress.ip_network(f"{iface_obj.ip}/{eff_prefix}", strict=False))
            except ValueError:
                continue
    return None


def gateway_extra_cidrs(ctx: Dict[str, Any], primary_cidr: Optional[str], target_iface: Optional[str] = None) -> List[str]:
    """On large subnets (e.g. /14) the router often lives outside our own /24.

    Return the /24 around each such gateway so discovery also covers the router's segment,
    still respecting the one-/24-per-target safety cap.
    """
    extras: List[str] = []
    try:
        primary_net = ipaddress.ip_network(primary_cidr, strict=False) if primary_cidr and "/" in primary_cidr else None
    except ValueError:
        primary_net = None
    for gw in ctx.get("gateways", []):
        if target_iface and gw.get("iface") and gw.get("iface") != target_iface:
            continue
        try:
            gw_ip = ipaddress.ip_address(gw.get("ip", ""))
        except ValueError:
            continue
        if gw_ip.version != 4 or (primary_net is not None and gw_ip in primary_net):
            continue
        net = str(ipaddress.ip_network(f"{gw_ip}/24", strict=False))
        if net not in extras and net != primary_cidr:
            extras.append(net)
    return extras


def _run_arp_scan_on_iface(
    arp_bin: str,
    target_iface: Optional[str],
    safe_cidr: str,
) -> tuple[bool, List[Dict[str, Any]], str]:
    base_args = [arp_bin, "--retry=2"]
    if target_iface:
        base_args.extend(["--interface", target_iface])
    base_args.append(safe_cidr)

    attempts = [base_args]
    sudo_bin = shutil.which("sudo")
    if sudo_bin:
        attempts.append([sudo_bin, "-n", *base_args])

    last_err = ""
    for cmd in attempts:
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
            if res.returncode == 0:
                return True, parse_arp_scan_output(res.stdout or ""), ""
            last_err = (res.stderr or res.stdout or "arp-scan failed").strip()
        except Exception as exc:
            last_err = str(exc)
    return False, [], last_err


def run_arp_scan(iface: Optional[str] = None) -> Dict[str, Any]:
    """Attempt L2 `arp-scan` (capped to max /24) across active non-Docker interfaces."""
    arp_bin = shutil.which("arp-scan")
    if not arp_bin:
        return {"ok": False, "error": "arp-scan not installed", "devices": []}

    ctx = collect_host_network_context()
    target_ifaces: List[str] = []
    if iface:
        if not re.match(r"^[a-zA-Z0-9_.:-]+$", iface):
            return {"ok": False, "error": "invalid interface name", "devices": []}
        target_ifaces = [iface]
    else:
        for gw in ctx.get("gateways", []):
            if gw.get("iface") and gw["iface"] not in target_ifaces:
                target_ifaces.append(gw["iface"])
        for item in ctx.get("interfaces", []):
            if not item.get("is_docker_bridge") and item.get("ifname") and item["ifname"] not in target_ifaces:
                target_ifaces.append(item["ifname"])

    if not target_ifaces:
        target_ifaces = [""]

    all_devs: List[Dict[str, Any]] = []
    scanned_cidrs: List[str] = []
    any_ok = False
    last_err = ""

    for ifname in target_ifaces:
        safe_cidr = _derive_safe_arp_target(ctx, ifname or None) or "--localnet"
        cidr_targets = [safe_cidr]
        if safe_cidr != "--localnet" and ifname:
            cidr_targets += gateway_extra_cidrs(ctx, safe_cidr, ifname)
        for tgt in cidr_targets:
            ok, devs, err = _run_arp_scan_on_iface(arp_bin, ifname or None, tgt)
            if ok:
                any_ok = True
                if tgt != "--localnet":
                    scanned_cidrs.append(tgt)
                for d in devs:
                    d["iface"] = ifname
                all_devs.extend(devs)
            elif err:
                last_err = err

    if any_ok:
        gw_ips = {gw["ip"] for gw in ctx.get("gateways", [])}
        mdns = collect_mdns_cache()
        ssdp = discover_ssdp_devices(timeout=0.8)
        leases = collect_router_lease_map(settings.router_lease_source)
        missing_hn = [
            d["ip"]
            for d in all_devs
            if not mdns.get(d["ip"], {}).get("hostname")
            and not leases.get(d["ip"])
            and not leases.get(d.get("mac", "").lower())
            and not resolve_hostname_fast(d["ip"])
        ]
        nbns = enrich_netbios_batch(missing_hn)
        for d in all_devs:
            ip = d["ip"]
            mac_l = d.get("mac", "").lower()
            md = mdns.get(ip, {})
            sd = ssdp.get(ip)
            d["hostname"] = md.get("hostname") or leases.get(ip) or leases.get(mac_l) or nbns.get(ip) or resolve_hostname_fast(ip)
            d["is_gateway"] = ip in gw_ips
            d["device_type"] = classify_device_type(
                ip=ip,
                mac=d.get("mac", ""),
                vendor=d.get("vendor", ""),
                hostname=d["hostname"],
                is_gateway=d["is_gateway"],
                mdns_services=md.get("services"),
                ssdp_info=sd,
            )
        return {
            "ok": True,
            "iface": ",".join(i for i in target_ifaces if i),
            "scanned_cidr": ", ".join(scanned_cidrs) if scanned_cidrs else "localnet",
            "scanned_cidrs": scanned_cidrs,
            "devices": all_devs,
        }

    return {
        "ok": False,
        "requires_privilege": True,
        "error": f"arp-scan needs raw socket access. Run once in terminal: sudo setcap cap_net_raw=ep {arp_bin}",
        "detail": last_err[:160],
        "devices": [],
    }


def build_network_topology(
    *,
    host_ctx: Dict[str, Any],
    lan_devices: List[Dict[str, Any]],
    sockets: Dict[str, Any],
    docker_overview: Dict[str, Any],
    actors: Optional[List[Dict[str, Any]]] = None,
    host_scans: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Assemble a Zenmap-style node-link topology graph across router, host, LAN, Docker, and external peers."""
    nodes: List[Dict[str, Any]] = []
    links: List[Dict[str, Any]] = []
    node_ids: set[str] = set()
    link_keys: set[tuple[str, str, str]] = set()

    actor_map = {a["ip"]: a for a in (actors or []) if a.get("ip")}
    scan_map = host_scans or {}

    def add_node(node: Dict[str, Any]) -> None:
        nid = node["id"]
        if nid not in node_ids:
            node_ids.add(nid)
            nodes.append(node)

    def add_link(src: str, dst: str, kind: str, label: str = "") -> None:
        key = (src, dst, kind)
        if key not in link_keys and src in node_ids and dst in node_ids:
            link_keys.add(key)
            links.append({"source": src, "target": dst, "kind": kind, "label": label})

    # 1. Local Host Node
    primary_ifaces = [i for i in host_ctx.get("interfaces", []) if not i.get("is_docker_bridge")]
    host_ip = primary_ifaces[0]["primary_ip"] if primary_ifaces else "127.0.0.1"
    host_id = "host:local"
    add_node(
        {
            "id": host_id,
            "role": "host",
            "is_self": True,
            "display_tag": "THIS MACHINE (YOU)",
            "label": host_ctx.get("hostname") or "localhost",
            "ip": host_ip,
            "subtitle": primary_ifaces[0]["addresses"][0] if primary_ifaces else "127.0.0.1/8",
            "interfaces": host_ctx.get("interfaces", []),
            "listening_count": len(sockets.get("listening", [])),
            "ports": (scan_map.get(host_ip) or {}).get("ports", []),
            "scanned_at": (scan_map.get(host_ip) or {}).get("scanned_at"),
            "os_guess": (scan_map.get(host_ip) or {}).get("os_guess", ""),
        }
    )

    # 2. Gateway / Router Nodes
    lan_by_ip: Dict[str, Dict[str, Any]] = {}
    for d in lan_devices:
        dip = d.get("ip", "")
        if dip and dip not in lan_by_ip:
            lan_by_ip[dip] = d
    gateway_ips: set[str] = set()
    primary_gw_id: Optional[str] = None
    for gw in host_ctx.get("gateways", []):
        gw_ip = gw["ip"]
        gateway_ips.add(gw_ip)
        gw_id = f"gw:{gw_ip}"
        if primary_gw_id is None:
            primary_gw_id = gw_id
        gw_neigh = lan_by_ip.get(gw_ip, {})
        gw_scan = scan_map.get(gw_ip, {})
        add_node(
            {
                "id": gw_id,
                "role": "gateway",
                "is_gateway": True,
                "device_type": "router",
                "display_tag": "ROUTER (GW)",
                "label": gw_neigh.get("hostname") or gw_scan.get("hostname") or "Router / Gateway",
                "ip": gw_ip,
                "mac": gw_neigh.get("mac", ""),
                "vendor": gw_neigh.get("vendor") or gw_scan.get("vendor") or "",
                "iface": gw.get("iface", ""),
                "ssid": detect_current_ssid(gw.get("iface", "")),
                "state": gw_neigh.get("state") or "GATEWAY",
                "first_seen": gw_neigh.get("first_seen"),
                "last_seen": gw_neigh.get("last_seen"),
                "os_guess": gw_scan.get("os_guess", ""),
                "ports": gw_scan.get("ports", []),
                "scanned_at": gw_scan.get("scanned_at"),
            }
        )
        add_link(host_id, gw_id, "uplink", gw.get("iface", ""))

    # 3. LAN Neighbor Devices (excluding gateway IPs already promoted to gateway nodes)
    mdns = collect_mdns_cache()
    ssdp = get_cached_ssdp_devices()
    v6_by_mac = collect_ipv6_neighbors_by_mac()
    now_ts = time.time()
    device_type_counts: Dict[str, int] = {}
    self_ips: set[str] = set()
    docker_nets: List[Any] = []
    for itf in host_ctx.get("interfaces", []):
        for cidr_str in itf.get("addresses", []):
            try:
                iobj = ipaddress.ip_interface(cidr_str)
            except ValueError:
                continue
            self_ips.add(str(iobj.ip))
            if itf.get("is_docker_bridge"):
                docker_nets.append(iobj.network)
    for dev in lan_devices:
        ip = dev.get("ip", "")
        if not ip or ip in gateway_ips or dev.get("is_gateway"):
            continue
        if ip in self_ips or (dev.get("mac", "") or "").lower().startswith("02:42:"):
            continue  # this machine itself, or a Docker container (shown in the Docker layer instead)
        try:
            if any(ipaddress.ip_address(ip) in n for n in docker_nets):
                continue
        except ValueError:
            pass
        nid = f"lan:{ip}"
        if nid in node_ids:
            continue
        scan = scan_map.get(ip, {})
        actor = actor_map.get(ip)
        threat_status = actor["status"] if actor else ""
        md = mdns.get(ip, {})
        sd = ssdp.get(ip)
        mac = dev.get("mac", "")
        hostname = dev.get("hostname") or scan.get("hostname") or md.get("hostname") or ""
        vendor = dev.get("vendor") or scan.get("vendor") or (lookup_mac_vendor(mac) if mac else "")
        ports = scan.get("ports", [])
        raw_type = dev.get("device_type", "")
        inferred_type = classify_device_type(
            ip=ip,
            mac=mac,
            vendor=vendor,
            hostname=hostname,
            label=dev.get("label", ""),
            is_gateway=False,
            ports=ports,
            mdns_services=md.get("services"),
            ssdp_info=sd,
        )
        dev_type = raw_type if (raw_type and raw_type != "unknown") else inferred_type
        device_type_counts[dev_type] = device_type_counts.get(dev_type, 0) + 1
        first_seen = dev.get("first_seen")
        add_node(
            {
                "id": nid,
                "role": "lan",
                "device_type": dev_type,
                "label": dev.get("label") or hostname or ip,
                "hostname": hostname,
                "ip": ip,
                "mac": mac,
                "vendor": vendor,
                "iface": dev.get("iface", ""),
                "state": dev.get("state", ""),
                "trusted": bool(dev.get("trusted")),
                "first_seen": first_seen,
                "last_seen": dev.get("last_seen"),
                "is_new": bool(first_seen and (now_ts - float(first_seen) <= 300)),
                "ipv6_addrs": v6_by_mac.get(mac.lower(), []) if mac else [],
                "ssdp_server": (sd or {}).get("server", ""),
                "os_guess": scan.get("os_guess", ""),
                "ports": ports,
                "scanned_at": scan.get("scanned_at"),
                "threat_status": threat_status,
            }
        )
        parent_id = primary_gw_id or host_id
        add_link(parent_id, nid, "lan", dev.get("iface", ""))

    # 4. Docker Bridges & Active Containers (only show UP/used bridges to avoid clutter)
    containers = docker_overview.get("containers", [])
    running_containers = [c for c in containers if c.get("state") == "running"]
    docker_ifaces = [i for i in host_ctx.get("interfaces", []) if i.get("is_docker_bridge")]

    bridge_nets: List[tuple[Dict[str, Any], Optional[ipaddress.IPv4Network]]] = []
    for br in docker_ifaces:
        try:
            net_obj = ipaddress.ip_network(br["addresses"][0], strict=False)
        except Exception:
            net_obj = None
        bridge_nets.append((br, net_obj))

    def _find_container_bridge(nets_dict: Dict[str, str]) -> Optional[str]:
        for _, cip in nets_dict.items():
            if not cip:
                continue
            try:
                caddr = ipaddress.ip_address(cip)
            except ValueError:
                continue
            for br, net_obj in bridge_nets:
                if net_obj and caddr in net_obj:
                    return f"bridge:{br['ifname']}"
        return None

    active_bridge_ids: set[str] = set()
    for c in running_containers[:18]:
        bid = _find_container_bridge(c.get("networks") or {})
        if bid:
            active_bridge_ids.add(bid)

    bridge_nodes_by_ip: Dict[str, str] = {}
    for br, _ in bridge_nets:
        br_id = f"bridge:{br['ifname']}"
        is_up = br.get("operstate", "").lower() == "up"
        if not is_up and br_id not in active_bridge_ids:
            continue
        add_node(
            {
                "id": br_id,
                "role": "docker_bridge",
                "label": br["ifname"],
                "ip": br["primary_ip"],
                "subtitle": br["addresses"][0],
            }
        )
        add_link(host_id, br_id, "docker", "bridge")
        bridge_nodes_by_ip[br["ifname"]] = br_id

    for c in running_containers[:18]:
        cid = f"ctr:{c['id']}"
        nets = c.get("networks") or {}
        first_ip = next((ip for ip in nets.values() if ip), "")
        add_node(
            {
                "id": cid,
                "role": "container",
                "label": c.get("name") or c["id"],
                "ip": first_ip or "host-net",
                "subtitle": c.get("image", ""),
                "security_flags": c.get("security_flags", []),
                "ports_str": c.get("ports", ""),
            }
        )
        matched_bridge = _find_container_bridge(nets)
        if matched_bridge and matched_bridge in node_ids:
            add_link(matched_bridge, cid, "docker", next(iter(nets.keys()), ""))
        elif bridge_nodes_by_ip:
            first_bridge = next(iter(bridge_nodes_by_ip.values()))
            add_link(first_bridge, cid, "docker", next(iter(nets.keys()), ""))
        else:
            add_link(host_id, cid, "docker", "")

    # 5. Active External Socket Peers (separated into Inbound/Threat vs Outbound by Local App)
    peer_agg: Dict[str, Dict[str, Any]] = {}
    for conn in sockets.get("connections", []):
        pip = conn.get("peer_ip", "")
        if not pip or pip in ("*", "0.0.0.0", "::", "127.0.0.1", "::1"):
            continue
        try:
            addr = ipaddress.ip_address(pip)
            if addr.is_loopback or addr.is_unspecified:
                continue
        except ValueError:
            continue
        entry = peer_agg.setdefault(
            pip,
            {
                "ports": set(),
                "local_ports": set(),
                "processes": set(),
                "anomalies": set(),
                "direction": "outbound",
                "count": 0,
            },
        )
        entry["count"] += 1
        if conn.get("direction") == "inbound":
            entry["direction"] = "inbound"
        if conn.get("local_port"):
            entry["local_ports"].add(str(conn["local_port"]))
        if conn.get("peer_port"):
            entry["ports"].add(str(conn["peer_port"]))
        if conn.get("process"):
            entry["processes"].add(conn["process"])
        if conn.get("anomaly"):
            entry["anomalies"].add(conn["anomaly"])

    app_groups: Dict[str, Dict[str, Any]] = {}
    for pip, info in list(peer_agg.items())[:30]:
        actor = actor_map.get(pip)
        threat_status = actor["status"] if actor else ""
        is_threat = bool(info["anomalies"]) or threat_status in ("tarpitted", "jailed", "banned")
        is_inbound = info["direction"] == "inbound"

        # Link to existing LAN/gateway node if peer is local
        existing_id = next(
            (x for x in (f"gw:{pip}", f"lan:{pip}") if x in node_ids),
            None,
        )
        if existing_id:
            add_link(host_id, existing_id, "socket", ",".join(sorted(info["ports"])[:3]))
            continue

        ext_id = f"ext:{pip}"
        scan = scan_map.get(pip, {})
        hostname = resolve_hostname_fast(pip)
        role = "threat" if is_threat else ("inbound" if is_inbound else "external")
        node_obj = {
            "id": ext_id,
            "role": role,
            "direction": info["direction"],
            "label": hostname or pip,
            "ip": pip,
            "ports_seen": sorted(info["ports"])[:6],
            "local_ports": sorted(info["local_ports"])[:4],
            "processes": sorted(info["processes"])[:4],
            "anomalies": sorted(info["anomalies"]),
            "conn_count": info["count"],
            "threat_status": threat_status,
            "threat_score": actor["score"] if actor else 0,
            "ports": scan.get("ports", []),
            "scanned_at": scan.get("scanned_at"),
        }
        add_node(node_obj)
        link_kind = "threat" if is_threat else ("inbound" if is_inbound else "socket")
        src_id, dst_id = (ext_id, host_id) if (is_inbound or is_threat) else (host_id, ext_id)
        add_link(src_id, dst_id, link_kind, ",".join(sorted(info["ports"])[:3]))

        # Aggregate normal outbound peers under the local application initiating them (chrome, firefox, etc.)
        if role == "external":
            proc_key = sorted(info["processes"])[0] if info["processes"] else "system/kernel"
            grp = app_groups.setdefault(
                proc_key,
                {"process": proc_key, "peers": [], "ports": set(), "conn_count": 0},
            )
            grp["conn_count"] += info["count"]
            grp["ports"].update(info["ports"])
            grp["peers"].append(
                {
                    "ip": pip,
                    "hostname": hostname,
                    "ports": sorted(info["ports"])[:4],
                    "count": info["count"],
                }
            )

    for proc_key, grp in list(app_groups.items())[:10]:
        app_id = f"app:{proc_key}"
        add_node(
            {
                "id": app_id,
                "role": "app_egress",
                "direction": "outbound",
                "label": proc_key,
                "ip": f"{len(grp['peers'])} remote host(s)",
                "peer_count": len(grp["peers"]),
                "conn_count": grp["conn_count"],
                "ports_seen": sorted(grp["ports"])[:6],
                "peers": grp["peers"],
            }
        )
        add_link(host_id, app_id, "app_outbound", ",".join(sorted(grp["ports"])[:3]))

    return {
        "nodes": nodes,
        "links": links,
        "summary": {
            "gateways": len(gateway_ips),
            "lan_devices": sum(1 for n in nodes if n["role"] == "lan"),
            "docker_running": len(running_containers),
            "docker_total": len(containers),
            "outbound_apps": len(app_groups),
            "inbound_peers": sum(1 for n in nodes if n["role"] == "inbound"),
            "threat_peers": sum(1 for n in nodes if n["role"] == "threat"),
            "external_peers": sum(1 for n in nodes if n["role"] in ("external", "inbound", "threat")),
            "scanned_hosts": len(scan_map),
            "device_types": device_type_counts,
        },
    }
