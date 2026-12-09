"""Network sockets, listening port exposure, LAN neighbor radar, and journalctl logs."""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
from typing import Any, Dict, List, Optional

from backend.collectors.passive_lan import (
    collect_ipv6_neighbors_by_mac,
    discover_ssdp_devices,
    enrich_netbios_batch,
    get_cached_ssdp_devices,
)
from backend.collectors.router_sync import collect_router_lease_map
from backend.config import settings
from backend.collectors.topology import (
    classify_device_type,
    collect_host_network_context,
    collect_mdns_cache,
    lookup_mac_vendor,
    parse_nmap_ping_xml,
    resolve_hostname_fast,
)


UNUSUAL_OUTBOUND_PORTS = {4444, 1337, 31337, 5555, 6666, 6667, 9001, 9050}

_SS_PROC_RE = re.compile(r'users:\(\("([^"]+)",pid=(\d+)')


def parse_ss_output(raw: str) -> Dict[str, Any]:
    """Parse `ss -tunapH` output into listening ports and active connections."""
    listening: List[Dict[str, Any]] = []
    connections: List[Dict[str, Any]] = []

    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0]
        state = parts[1]
        local_addr = parts[4]
        peer_addr = parts[5] if len(parts) > 5 else ""
        proc_match = _SS_PROC_RE.search(line)
        proc_name = proc_match.group(1) if proc_match else ""
        pid = int(proc_match.group(2)) if proc_match else None

        local_ip, local_port = _split_host_port(local_addr)
        peer_ip, peer_port = _split_host_port(peer_addr)

        if state == "LISTEN" or (proto.startswith("udp") and peer_ip in ("*", "0.0.0.0", "::", "")):
            exposed_public = local_ip in ("0.0.0.0", "::", "*")
            listening.append(
                {
                    "proto": proto,
                    "state": state,
                    "local_ip": local_ip,
                    "local_port": local_port,
                    "process": proc_name,
                    "pid": pid,
                    "exposed_all_interfaces": exposed_public,
                }
            )
        else:
            anomaly = None
            if peer_port and peer_port.isdigit() and int(peer_port) in UNUSUAL_OUTBOUND_PORTS:
                anomaly = f"unusual_port:{peer_port}"
            connections.append(
                {
                    "proto": proto,
                    "state": state,
                    "local": local_addr,
                    "local_port": local_port,
                    "peer_ip": peer_ip,
                    "peer_port": peer_port,
                    "process": proc_name,
                    "pid": pid,
                    "anomaly": anomaly,
                    "direction": "outbound",
                }
            )

    tcp_listen_ports = {l["local_port"] for l in listening if l["proto"].startswith("tcp") and l.get("local_port")}
    for c in connections:
        if c["proto"].startswith("tcp") and c["local_port"] in tcp_listen_ports:
            c["direction"] = "inbound"

    return {
        "listening": sorted(listening, key=lambda x: (0 if x["exposed_all_interfaces"] else 1, x["local_port"])),
        "connections": connections[:300],
        "total_connections": len(connections),
    }


def collect_sockets() -> Dict[str, Any]:
    """Collect active listening ports and socket connections via `ss`."""
    ss_bin = shutil.which("ss")
    if not ss_bin:
        return {"available": False, "listening": [], "connections": [], "error": "ss not found"}
    try:
        res = subprocess.run(
            [ss_bin, "-tunapH"],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        parsed = parse_ss_output(res.stdout or "")
        parsed["available"] = True
        return parsed
    except Exception as exc:
        return {"available": False, "listening": [], "connections": [], "error": str(exc)}


def parse_ip_neigh(raw: str) -> List[Dict[str, Any]]:
    """Parse `ip neigh show` output into structured LAN neighbor entries."""
    devices: List[Dict[str, Any]] = []
    for line in raw.splitlines():
        parts = line.strip().split()
        if not parts:
            continue
        ip = parts[0]
        iface = ""
        mac = ""
        state = parts[-1] if parts else ""
        if "dev" in parts:
            idx = parts.index("dev")
            if idx + 1 < len(parts):
                iface = parts[idx + 1]
        if "lladdr" in parts:
            idx = parts.index("lladdr")
            if idx + 1 < len(parts):
                mac = parts[idx + 1].lower()
        if mac:
            devices.append(
                {
                    "ip": ip,
                    "mac": mac,
                    "iface": iface,
                    "state": state,
                }
            )
    return devices


def collect_lan_neighbors() -> Dict[str, Any]:
    """Read local ARP/NDP neighbor cache via `ip neigh show`, enriched with OUI vendor, mDNS/SSDP & IPv6."""
    ip_bin = shutil.which("ip")
    if not ip_bin:
        return {"available": False, "devices": [], "error": "ip command not found"}
    try:
        res = subprocess.run(
            [ip_bin, "neigh", "show"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        devices = parse_ip_neigh(res.stdout or "")
        ctx = collect_host_network_context()
        mdns = collect_mdns_cache()
        ssdp = get_cached_ssdp_devices()
        leases = collect_router_lease_map(settings.router_lease_source)
        v6_by_mac = collect_ipv6_neighbors_by_mac()
        gw_ips = {gw["ip"] for gw in ctx.get("gateways", [])}
        for dev in devices:
            ip = dev.get("ip", "")
            mac = dev.get("mac", "")
            md = mdns.get(ip, {})
            sd = ssdp.get(ip)
            dev["vendor"] = lookup_mac_vendor(mac)
            dev["hostname"] = md.get("hostname") or leases.get(ip) or leases.get(mac.lower()) or resolve_hostname_fast(ip)
            dev["is_gateway"] = ip in gw_ips
            dev["ipv6_addrs"] = v6_by_mac.get(mac.lower(), []) if mac else []
            dev["device_type"] = classify_device_type(
                ip=ip,
                mac=mac,
                vendor=dev["vendor"],
                hostname=dev["hostname"],
                is_gateway=dev["is_gateway"],
                mdns_services=md.get("services"),
                ssdp_info=sd,
            )
        return {"available": True, "devices": devices, "gateways": ctx.get("gateways", [])}
    except Exception as exc:
        return {"available": False, "devices": [], "error": str(exc)}


def derive_safe_scan_cidr(local_ip: str, prefix_len: int) -> Optional[str]:
    """Cap active LAN ping scans to at most a /24 so huge networks (e.g. /14) are never flooded."""
    try:
        iface = ipaddress.ip_interface(f"{local_ip}/{prefix_len}")
        if iface.ip.version != 4 or iface.ip.is_loopback:
            return None
        effective_prefix = max(24, iface.network.prefixlen)
        net = ipaddress.ip_network(f"{iface.ip}/{effective_prefix}", strict=False)
        return str(net)
    except ValueError:
        return None


def discover_lan_hosts(target_cidr: Optional[str] = None) -> Dict[str, Any]:
    """Perform a safe, scoped ping sweep (max /24) via nmap to populate ARP/neighbor table."""
    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        return {"ok": False, "error": "nmap not installed", "devices": []}

    cidr = target_cidr
    if not cidr:
        # Infer default IPv4 primary interface via `ip -4 route get 1.1.1.1`
        ip_bin = shutil.which("ip")
        if ip_bin:
            r = subprocess.run(
                [ip_bin, "-4", "-j", "addr", "show", "up"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if r.returncode == 0:
                try:
                    ifaces = json.loads(r.stdout)
                    for item in ifaces:
                        ifname = item.get("ifname", "")
                        if ifname == "lo" or ifname.startswith(("docker", "br-", "veth")):
                            continue
                        for addr_info in item.get("addr_info", []):
                            if addr_info.get("family") == "inet":
                                cidr = derive_safe_scan_cidr(
                                    addr_info["local"], int(addr_info["prefixlen"])
                                )
                                if cidr:
                                    break
                        if cidr:
                            break
                except Exception:
                    pass

    if not cidr:
        return {"ok": False, "error": "could not determine a safe /24 LAN subnet", "devices": []}

    # Validate subnet size <= 256 hosts
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        if net.num_addresses > 256:
            return {
                "ok": False,
                "error": f"refusing active scan larger than /24 ({net})",
                "devices": [],
            }
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "devices": []}

    try:
        targets = [str(net)]
        ctx = collect_host_network_context()
        from backend.collectors.topology import gateway_extra_cidrs

        # On big subnets (e.g. a /14 campus network) the router lives in a different /24:
        # sweep that /24 too so the router's neighbours are discovered.
        targets.extend(c for c in gateway_extra_cidrs(ctx, str(net)) if c not in targets)

        res = subprocess.run(
            [nmap_bin, "-sn", "-T4", "-PS22,80,443,445,3389,5353,62078,8080", "-PA80,443", "-oX", "-", *targets],
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
        nmap_hosts = parse_nmap_ping_xml(res.stdout or "")
        ssdp = discover_ssdp_devices(timeout=0.8)
        neigh = collect_lan_neighbors()
        mdns = collect_mdns_cache()
        leases = collect_router_lease_map(settings.router_lease_source)
        gw_ips = {gw["ip"] for gw in ctx.get("gateways", [])}

        # Merge kernel neighbor entries with L3 nmap-discovered hosts
        by_ip: Dict[str, Dict[str, Any]] = {}
        for dev in neigh.get("devices", []):
            ip = dev.get("ip", "")
            if ip:
                by_ip[ip] = dev

        for nh in nmap_hosts:
            ip = nh.get("ip", "")
            if not ip:
                continue
            existing = by_ip.get(ip)
            if existing:
                if not existing.get("hostname") and nh.get("hostname"):
                    existing["hostname"] = nh["hostname"]
                if not existing.get("vendor") and nh.get("vendor"):
                    existing["vendor"] = nh["vendor"]
                if not existing.get("mac") and nh.get("mac"):
                    existing["mac"] = nh["mac"]
                existing["state"] = "REACHABLE"
            else:
                md = mdns.get(ip, {})
                sd = ssdp.get(ip)
                hn = nh.get("hostname") or md.get("hostname") or leases.get(ip) or leases.get(nh.get("mac", "").lower()) or resolve_hostname_fast(ip)
                vendor = nh.get("vendor") or (lookup_mac_vendor(nh.get("mac", "")) if nh.get("mac") else "")
                is_gw = ip in gw_ips
                by_ip[ip] = {
                    "ip": ip,
                    "mac": nh.get("mac", ""),
                    "iface": ctx["gateways"][0]["iface"] if ctx.get("gateways") else "",
                    "state": "REACHABLE",
                    "vendor": vendor,
                    "hostname": hn,
                    "is_gateway": is_gw,
                    "device_type": classify_device_type(
                        ip=ip,
                        mac=nh.get("mac", ""),
                        vendor=vendor,
                        hostname=hn,
                        is_gateway=is_gw,
                        mdns_services=md.get("services"),
                        ssdp_info=sd,
                    ),
                }

        merged_devices = list(by_ip.values())
        missing_hn = [d["ip"] for d in merged_devices if not d.get("hostname")]
        nbns = enrich_netbios_batch(missing_hn)
        for d in merged_devices:
            ip = d.get("ip", "")
            if not d.get("hostname") and ip in nbns:
                d["hostname"] = nbns[ip]
            if d.get("device_type") in ("", "unknown"):
                d["device_type"] = classify_device_type(
                    ip=ip,
                    mac=d.get("mac", ""),
                    vendor=d.get("vendor", ""),
                    hostname=d.get("hostname", ""),
                    is_gateway=bool(d.get("is_gateway")),
                    mdns_services=mdns.get(ip, {}).get("services"),
                    ssdp_info=ssdp.get(ip),
                )

        return {"ok": True, "scanned_cidr": str(net), "scanned_cidrs": targets, "devices": merged_devices}
    except Exception as exc:
        return {"ok": False, "error": str(exc), "devices": []}


def collect_journal_logs(limit: int = 80, unit: Optional[str] = None) -> Dict[str, Any]:
    """Read recent systemd journal logs safely."""
    jctl = shutil.which("journalctl")
    if not jctl:
        return {"available": False, "entries": [], "error": "journalctl not found"}

    limit = max(10, min(int(limit), 300))
    cmd = [jctl, "-n", str(limit), "--no-pager", "-o", "json"]
    if unit and re.match(r"^[a-zA-Z0-9_.@-]+$", unit):
        cmd.extend(["-u", unit])

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=4, check=False)
        if res.returncode != 0 and not res.stdout.strip():
            return {"available": False, "entries": [], "error": (res.stderr or "journalctl denied").strip()}
        entries: List[Dict[str, Any]] = []
        for line in res.stdout.splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                entries.append(
                    {
                        "ts": obj.get("__REALTIME_TIMESTAMP", ""),
                        "unit": obj.get("_SYSTEMD_UNIT") or obj.get("SYSLOG_IDENTIFIER") or "kernel",
                        "priority": obj.get("PRIORITY", "6"),
                        "message": str(obj.get("MESSAGE", ""))[:400],
                    }
                )
            except json.JSONDecodeError:
                continue
        entries.reverse()
        return {"available": True, "entries": entries}
    except Exception as exc:
        return {"available": False, "entries": [], "error": str(exc)}


def _split_host_port(addr: str) -> tuple[str, str]:
    if not addr:
        return "", ""
    if addr.startswith("[") and "]:" in addr:
        host, port = addr[1:].rsplit("]:", 1)
        return host, port
    if ":" in addr:
        host, port = addr.rsplit(":", 1)
        return host.strip("%") if "%" not in host else host.split("%", 1)[0], port
    return addr, ""
