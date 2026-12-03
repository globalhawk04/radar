"""RADAR Device Lab: per-device scan menu with built-in teaching.

Every scan profile carries a plain-English lesson (what it does, how it works on the
wire, what you can learn, how noisy it is) so the UI can teach while it scans.
Results are parsed from nmap XML into structured findings, each with its own
explanation, plus the raw human-readable nmap output for learners who want it.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional

from backend.collectors.fingerprint import explain_protocol
from backend.collectors.topology import lookup_mac_vendor, resolve_hostname_fast

# ---------------------------------------------------------------------------
# Scan profiles (the "menu"). `args` never include the target; it is appended.
# ---------------------------------------------------------------------------

SCAN_PROFILES: Dict[str, Dict[str, Any]] = {
    "ping": {
        "name": "Is It Alive? (Host Discovery)",
        "category": "discover",
        "tool": "nmap",
        "args": ["-sn", "-PE", "-PS22,80,443,445,3389,5353,62078,8080", "-PA80,443"],
        "needs_raw": False,
        "timeout": 30,
        "noise": "very low",
        "what": "Checks whether the device is online right now, without looking at any of its services.",
        "how": "Sends a handful of tiny 'knock' packets: ARP (on your local segment), ICMP echo (ping), and TCP connection attempts to common ports. Any reply—even a refusal—proves something is there.",
        "learn": "Up/down status, round-trip latency, and (on the same LAN) the hardware MAC address.",
        "tip": "Phones often ignore pings to save battery and still show up because they answer ARP. A device that is 'down' here may simply be asleep.",
    },
    "quick": {
        "name": "Quick Port Scan (Top 100)",
        "category": "ports",
        "tool": "nmap",
        "args": ["-sT", "-T4", "--top-ports", "100", "--max-retries", "1"],
        "needs_raw": False,
        "timeout": 60,
        "noise": "low",
        "what": "Finds which of the 100 most commonly used TCP ports are open.",
        "how": "A TCP connect scan: for each port your computer completes a normal three-way handshake (SYN → SYN/ACK → ACK) and immediately hangs up. Open = handshake completed, Closed = device replied with RST, Filtered = no reply (a firewall dropped it).",
        "learn": "Which network 'doors' are open, which tells you what jobs the device does (web server, file share, printer, smart-TV casting…).",
        "tip": "Start here. Most home devices expose 0–5 ports. Each open port is listed below with what it means.",
    },
    "services": {
        "name": "Service & Version Detection",
        "category": "ports",
        "tool": "nmap",
        "args": ["-sT", "-sV", "--version-intensity", "5", "-T4", "--top-ports", "1000", "--max-retries", "1"],
        "needs_raw": False,
        "timeout": 180,
        "noise": "medium",
        "what": "Scans the top 1,000 TCP ports AND asks each open one what software is answering and which version.",
        "how": "After finding open ports, nmap sends protocol-specific probes (an HTTP GET, an SSH hello, etc.) and matches the replies against a database of ~12,000 service fingerprints.",
        "learn": "Exact products and versions (e.g. 'OpenSSH 8.9p1', 'lighttpd 1.4'), which is what you need to check for known vulnerabilities (CVEs) or outdated firmware.",
        "tip": "Versions matter: an old version number is the #1 clue that a device needs a firmware update.",
    },
    "scripts": {
        "name": "Safe Scripts (NSE default)",
        "category": "deep",
        "tool": "nmap",
        "args": ["-sT", "-sV", "-sC", "-T4", "--top-ports", "200", "--max-retries", "1"],
        "needs_raw": False,
        "timeout": 240,
        "noise": "medium",
        "what": "Runs nmap's 'default' Scripting Engine set against open services — read-only information gathering.",
        "how": "NSE scripts speak each protocol a little more deeply: read web page titles, list TLS certificate details, ask SMB for the computer name, check which SSH key types are offered, and so on. The default set is chosen to be safe and non-intrusive.",
        "learn": "Device names, web page titles, certificate owners, SMB/NetBIOS names, supported encryption — often the details that finally identify a mystery device.",
        "tip": "Look at the 'script' lines under each port. A certificate's 'Subject' or an HTTP title often names the product outright.",
    },
    "full_tcp": {
        "name": "All 65,535 TCP Ports",
        "category": "ports",
        "tool": "nmap",
        "args": ["-sT", "-T4", "-p-", "--max-retries", "1", "--min-rate", "800"],
        "needs_raw": False,
        "timeout": 420,
        "noise": "high",
        "what": "Checks every possible TCP port, not just the popular ones.",
        "how": "The same connect scan as the quick scan, repeated 65,535 times. Rate-limited so it finishes in a few minutes.",
        "learn": "Services hiding on unusual high ports — admin panels, debug interfaces, IoT cloud agents, or software that should not be there.",
        "tip": "Slow and noisy. Run it on a device you care about after the quick scan, not on everything.",
    },
    "os": {
        "name": "Operating System Fingerprint",
        "category": "deep",
        "tool": "nmap",
        "args": ["-O", "--osscan-guess", "-T4", "--top-ports", "100", "--max-retries", "1"],
        "needs_raw": True,
        "timeout": 120,
        "noise": "medium",
        "what": "Guesses the operating system (Linux, Windows, iOS, embedded RTOS…) from how the device's network stack behaves.",
        "how": "Sends deliberately unusual TCP/UDP/ICMP packets and measures tiny quirks in the replies — initial TTL, TCP window size, option ordering, IP ID sequences — then compares them to ~6,000 known OS fingerprints.",
        "learn": "The OS family and often the version, plus a confidence percentage.",
        "tip": "Works best when the device has at least one open AND one closed port. Needs raw-socket permission (see below if it's not enabled).",
    },
    "udp": {
        "name": "UDP Services (Top 50)",
        "category": "ports",
        "tool": "nmap",
        "args": ["-sU", "-T4", "--top-ports", "50", "--max-retries", "1", "--host-timeout", "150s"],
        "needs_raw": True,
        "timeout": 180,
        "noise": "medium",
        "what": "Checks the 50 most common UDP ports — DNS, DHCP, mDNS, SNMP, SSDP/UPnP, NTP, etc.",
        "how": "UDP has no handshake, so nmap sends a protocol-appropriate packet and waits. A reply = open; an ICMP 'port unreachable' = closed; silence = 'open|filtered' (can't tell).",
        "learn": "Discovery and management services that TCP scans never see. SNMP (161) and UPnP (1900) on IoT devices are classic findings.",
        "tip": "'open|filtered' is normal and ambiguous for UDP — it's one of the most important lessons in network scanning.",
    },
    "traceroute": {
        "name": "Route / Hop Path",
        "category": "discover",
        "tool": "tracepath",
        "args": ["-n", "-m", "12"],
        "needs_raw": False,
        "timeout": 40,
        "noise": "very low",
        "what": "Shows every router your packets pass through on the way to this device.",
        "how": "Sends packets with a Time-To-Live of 1, 2, 3… Each router that decrements TTL to zero sends back an 'expired' message, revealing itself hop by hop.",
        "learn": "Whether the device is on your local segment (1 hop) or behind other routers, and where latency is added.",
        "tip": "A LAN device should be 1 hop away. More hops means it's on another subnet — useful on big campus/office networks.",
    },
    "names": {
        "name": "Name Lookups (DNS / mDNS / NetBIOS)",
        "category": "discover",
        "tool": "builtin",
        "args": [],
        "needs_raw": False,
        "timeout": 20,
        "noise": "very low",
        "what": "Asks the network what this device calls itself.",
        "how": "Three different naming systems: reverse DNS (asks your DNS server), multicast DNS / Bonjour (asks the device on 224.0.0.251), and NetBIOS (the old Windows naming protocol on UDP 137).",
        "learn": "Human names like 'Living-Room-TV', 'Johns-iPhone', 'DESKTOP-8F2K' — the fastest way to identify a device.",
        "tip": "Many devices answer only one of these. Apple gear prefers mDNS, Windows prefers NetBIOS, routers usually populate DNS.",
    },
}

PROFILE_ORDER = ["names", "ping", "quick", "services", "scripts", "os", "udp", "full_tcp", "traceroute"]

_SAFE_TARGET_RE = re.compile(r"^[0-9a-fA-F:.]+$")


def _nmap_has_raw_caps(nmap_bin: str) -> bool:
    """True if the nmap binary has CAP_NET_RAW via setcap (lets non-root do -O / -sU / -sS)."""
    getcap = shutil.which("getcap") or "/usr/sbin/getcap"
    if not os.path.exists(getcap):
        return False
    try:
        r = subprocess.run([getcap, nmap_bin], capture_output=True, text=True, timeout=3, check=False)
        return "cap_net_raw" in (r.stdout or "")
    except Exception:
        return False


def raw_privilege_status() -> Dict[str, Any]:
    nmap_bin = shutil.which("nmap") or ""
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    has_caps = bool(nmap_bin) and _nmap_has_raw_caps(nmap_bin)
    return {
        "nmap": bool(nmap_bin),
        "is_root": is_root,
        "nmap_raw_caps": has_caps,
        "raw_ok": is_root or has_caps,
        "enable_hint": (
            f"sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip {nmap_bin or '/usr/bin/nmap'}"
        ),
        "explanation": (
            "OS fingerprinting and UDP scans craft packets by hand, which Linux only allows for root or for "
            "programs granted the CAP_NET_RAW capability. Running that one setcap command lets RADAR stay a "
            "normal user while nmap alone gets raw-socket permission."
        ),
    }


def list_scan_profiles() -> Dict[str, Any]:
    priv = raw_privilege_status()
    out = []
    for pid in PROFILE_ORDER:
        p = SCAN_PROFILES[pid]
        tool_ok = p["tool"] == "builtin" or bool(shutil.which(p["tool"]))
        out.append(
            {
                "id": pid,
                **{k: v for k, v in p.items() if k != "args"},
                "command_preview": build_command_preview(pid, "<target>", priv),
                "available": tool_ok and (not p["needs_raw"] or priv["raw_ok"]),
                "blocked_reason": (
                    "" if tool_ok and (not p["needs_raw"] or priv["raw_ok"])
                    else (f"{p['tool']} is not installed" if not tool_ok else "needs raw-socket permission")
                ),
            }
        )
    return {"profiles": out, "privileges": priv, "authorization_notice": AUTHORIZATION_NOTICE}


AUTHORIZATION_NOTICE = (
    "Only scan devices you own or have permission to test. Discovery and name lookups are passive-ish and "
    "normal on any network, but port, script and OS scans probe someone else's device — on shared Wi-Fi "
    "(campus, office, hotel, café) that can break the network's acceptable-use policy or the law."
)


def _effective_args(profile_id: str, priv: Dict[str, Any]) -> List[str]:
    p = SCAN_PROFILES[profile_id]
    args = list(p["args"])
    if not priv.get("raw_ok"):
        args = [a for a in args if a != "-PE"]  # ICMP echo needs raw sockets; TCP/ARP knocks still work
    extra = ["--privileged"] if p["tool"] == "nmap" and priv.get("nmap_raw_caps") and not priv.get("is_root") else []
    return extra + args


def build_command_preview(profile_id: str, target: str, priv: Optional[Dict[str, Any]] = None) -> str:
    p = SCAN_PROFILES[profile_id]
    if p["tool"] == "builtin":
        return f"dig -x {target}; avahi-resolve -a {target}; nmblookup -A {target}"
    priv = priv or raw_privilege_status()
    return " ".join([p["tool"], *_effective_args(profile_id, priv), target])


def _validate_target(ip: str) -> Optional[str]:
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return None
    if addr.is_multicast or addr.is_unspecified:
        return None
    t = str(addr)
    return t if _SAFE_TARGET_RE.match(t) else None


# ---------------------------------------------------------------------------
# XML parsing (richer than the topology parser: scripts, OS classes, hops, timing)
# ---------------------------------------------------------------------------

def parse_lab_nmap_xml(xml_text: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "status": "unknown",
        "reason": "",
        "latency_ms": None,
        "mac": "",
        "vendor": "",
        "hostname": "",
        "ports": [],
        "closed_count": 0,
        "filtered_count": 0,
        "os_matches": [],
        "host_scripts": [],
        "hops": [],
        "uptime": "",
    }
    if not xml_text or not xml_text.strip():
        return out
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out
    host = root.find("host")
    if host is None:
        out["status"] = "down"
        return out

    st = host.find("status")
    if st is not None:
        out["status"] = st.attrib.get("state", "unknown")
        out["reason"] = st.attrib.get("reason", "")
    times = host.find("times")
    if times is not None and times.attrib.get("srtt"):
        try:
            out["latency_ms"] = round(int(times.attrib["srtt"]) / 1000.0, 2)
        except ValueError:
            pass
    for addr in host.findall("address"):
        if addr.attrib.get("addrtype") == "mac":
            out["mac"] = addr.attrib.get("addr", "").lower()
            out["vendor"] = addr.attrib.get("vendor", "")
    if out["mac"] and not out["vendor"]:
        out["vendor"] = lookup_mac_vendor(out["mac"])
    hn = host.find("hostnames/hostname")
    if hn is not None:
        out["hostname"] = hn.attrib.get("name", "")

    ports_el = host.find("ports")
    if ports_el is not None:
        for ex in ports_el.findall("extraports"):
            cnt = int(ex.attrib.get("count", "0") or 0)
            stt = ex.attrib.get("state", "")
            if "closed" in stt:
                out["closed_count"] += cnt
            elif "filtered" in stt:
                out["filtered_count"] += cnt
        for p in ports_el.findall("port"):
            se = p.find("state")
            pstate = se.attrib.get("state", "") if se is not None else ""
            if pstate == "closed":
                out["closed_count"] += 1
                continue
            if pstate == "filtered":
                out["filtered_count"] += 1
                continue
            svc = p.find("service")
            sa = svc.attrib if svc is not None else {}
            scripts = [
                {"id": s.attrib.get("id", ""), "output": (s.attrib.get("output", "") or "").strip()[:1500]}
                for s in p.findall("script")
            ]
            out["ports"].append(
                {
                    "port": int(p.attrib.get("portid", 0)),
                    "proto": p.attrib.get("protocol", "tcp"),
                    "state": pstate,
                    "reason": se.attrib.get("reason", "") if se is not None else "",
                    "service": sa.get("name", ""),
                    "product": sa.get("product", ""),
                    "version": sa.get("version", ""),
                    "extrainfo": sa.get("extrainfo", ""),
                    "devicetype": sa.get("devicetype", ""),
                    "ostype": sa.get("ostype", ""),
                    "tunnel": sa.get("tunnel", ""),
                    "scripts": scripts,
                }
            )

    os_el = host.find("os")
    if os_el is not None:
        for m in os_el.findall("osmatch")[:4]:
            classes = [
                " ".join(x for x in (c.attrib.get("vendor"), c.attrib.get("osfamily"), c.attrib.get("osgen"), c.attrib.get("type")) if x)
                for c in m.findall("osclass")[:2]
            ]
            out["os_matches"].append(
                {"name": m.attrib.get("name", ""), "accuracy": int(m.attrib.get("accuracy", "0") or 0), "classes": classes}
            )
    up = host.find("uptime")
    if up is not None:
        try:
            secs = int(up.attrib.get("seconds", "0"))
            out["uptime"] = f"~{secs // 86400}d {(secs % 86400) // 3600}h (since {up.attrib.get('lastboot', '?')})"
        except ValueError:
            pass
    for s in host.findall("hostscript/script"):
        out["host_scripts"].append({"id": s.attrib.get("id", ""), "output": (s.attrib.get("output", "") or "").strip()[:1500]})
    for hop in host.findall("trace/hop"):
        out["hops"].append({"ttl": hop.attrib.get("ttl"), "ip": hop.attrib.get("ipaddr", ""), "rtt": hop.attrib.get("rtt", ""), "host": hop.attrib.get("host", "")})
    return out


def parse_tracepath(raw: str) -> List[Dict[str, Any]]:
    hops: List[Dict[str, Any]] = []
    for line in raw.splitlines():
        m = re.match(r"^\s*(\d+)\??:\s+(\S+)\s+([\d.]+ms)?", line)
        if not m:
            continue
        ip = m.group(2)
        if ip in ("[LOCALHOST]", "no"):
            continue
        if hops and hops[-1]["ttl"] == m.group(1) and hops[-1]["ip"] == ip:
            continue
        hops.append({"ttl": m.group(1), "ip": ip, "rtt": (m.group(3) or "").replace("ms", ""), "host": ""})
    return hops


# ---------------------------------------------------------------------------
# Teaching: turn parsed results into findings with explanations
# ---------------------------------------------------------------------------

_RISKY_PORTS = {
    23: "Telnet sends passwords in plain text. It should almost never be enabled on a modern device.",
    21: "FTP sends credentials unencrypted. Prefer SFTP/FTPS.",
    445: "SMB file sharing. Fine on a trusted PC, but historically the target of worms (WannaCry/EternalBlue).",
    3389: "Remote Desktop. Never expose it to the internet; on a LAN make sure Network Level Authentication is on.",
    5900: "VNC remote screen. Often configured with weak or no passwords.",
    1900: "UPnP/SSDP. Lets apps on the LAN open ports in your router automatically — convenient but abusable.",
    161: "SNMP management. Default 'public' community strings leak a lot of device detail.",
    6379: "Redis database. Should never be reachable by other devices without a password.",
    9200: "Elasticsearch. Frequently left open without authentication.",
    2375: "Docker API without TLS = full root control of the host for anyone who can reach it.",
}


def _explain_port(p: Dict[str, Any]) -> Dict[str, Any]:
    info = explain_protocol(p.get("port"), p.get("service", ""))
    sw = " ".join(x for x in (p.get("product"), p.get("version"), p.get("extrainfo")) if x)
    state_txt = {
        "open": "Something is actively listening and accepted the connection.",
        "open|filtered": "UDP gave no answer: either open and quiet, or a firewall dropped the probe. Ambiguous by nature.",
    }.get(p.get("state", ""), "")
    return {
        **p,
        "software": sw,
        "protocol_name": info.get("protocol", ""),
        "what_it_is": info.get("language", ""),
        "why_devices_speak_it": info.get("why_devices_speak_it", ""),
        "risk": info.get("risk", "info"),
        "guidance": _RISKY_PORTS.get(int(p.get("port") or 0)) or info.get("guidance", ""),
        "state_meaning": state_txt,
    }


def build_findings(profile_id: str, parsed: Dict[str, Any], target: str) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    status = parsed.get("status")
    ports = [_explain_port(p) for p in parsed.get("ports", [])]

    if profile_id in ("ping",) or status in ("up", "down"):
        if status == "up":
            why = parsed.get("reason", "")
            reason_txt = {
                "arp-response": "it answered an ARP 'who-has' request — it's on your local network segment",
                "echo-reply": "it answered a ping (ICMP echo)",
                "syn-ack": "it accepted a TCP connection",
                "conn-refused": "it actively refused a TCP connection (refusing still proves it's alive)",
                "reset": "it sent a TCP reset (alive, port closed)",
                "localhost-response": "it's this machine",
            }.get(why, f"reply type: {why}" if why else "it replied")
            lat = f" Round-trip latency {parsed['latency_ms']} ms." if parsed.get("latency_ms") is not None else ""
            findings.append({"level": "ok", "title": "Device is ONLINE", "detail": f"RADAR knows because {reason_txt}.{lat}"})
        elif status == "down":
            findings.append(
                {
                    "level": "warn",
                    "title": "No reply — device looks offline",
                    "detail": "It may be asleep (phones), have left the network, or a firewall / Wi-Fi 'client isolation' may be blocking device-to-device traffic. Try again later or check the router's client list.",
                }
            )

    if parsed.get("mac"):
        findings.append(
            {
                "level": "info",
                "title": f"Hardware address {parsed['mac']}",
                "detail": describe_mac(parsed["mac"], parsed.get("vendor", "")),
            }
        )

    if profile_id in ("quick", "services", "scripts", "full_tcp", "udp", "os"):
        if ports:
            findings.append(
                {
                    "level": "info",
                    "title": f"{len(ports)} open port(s) found",
                    "detail": "Each open port is a service the device offers to the network. See the port list for what each one means.",
                }
            )
        elif status == "up":
            findings.append(
                {
                    "level": "ok",
                    "title": "No open ports in this range",
                    "detail": "Typical for phones and well-firewalled laptops: they talk OUT to the internet but accept nothing IN. That's good security hygiene.",
                }
            )
        closed, filt = parsed.get("closed_count", 0), parsed.get("filtered_count", 0)
        if closed or filt:
            findings.append(
                {
                    "level": "info",
                    "title": f"{closed} closed / {filt} filtered",
                    "detail": "Closed = the device replied 'nothing here' (RST). Filtered = no reply at all, meaning a firewall silently dropped the probe. Lots of 'filtered' means the device runs a firewall.",
                }
            )
        for p in ports:
            g = _RISKY_PORTS.get(int(p.get("port") or 0))
            if g:
                findings.append({"level": "warn", "title": f"Port {p['port']}/{p['proto']} deserves attention", "detail": g})

    for m in parsed.get("os_matches", [])[:1]:
        findings.append(
            {
                "level": "info",
                "title": f"OS guess: {m['name']} ({m['accuracy']}% match)",
                "detail": "Based on TCP/IP stack quirks. Above ~90% is usually right about the family; exact versions are often off.",
            }
        )
    if profile_id == "os" and not parsed.get("os_matches") and status == "up":
        findings.append(
            {
                "level": "warn",
                "title": "No confident OS match",
                "detail": "OS detection needs at least one open and one closed port to compare. Firewalled devices (all ports filtered) usually can't be fingerprinted.",
            }
        )
    if parsed.get("uptime"):
        findings.append({"level": "info", "title": f"Uptime {parsed['uptime']}", "detail": "Estimated from TCP timestamps. Very long uptimes can mean missed security updates (no reboots)."})
    for p in ports:
        for s in p.get("scripts", []):
            if s["id"] in ("http-title", "ssl-cert", "smb-os-discovery", "nbstat", "upnp-info", "http-server-header", "ssh-hostkey"):
                first = s["output"].splitlines()[0] if s["output"] else ""
                findings.append({"level": "info", "title": f"{s['id']} on {p['port']}", "detail": first[:220]})
    for s in parsed.get("host_scripts", []):
        first = s["output"].splitlines()[0] if s["output"] else ""
        findings.append({"level": "info", "title": f"Host script {s['id']}", "detail": first[:220]})
    hops = parsed.get("hops", [])
    if hops:
        n = len(hops)
        findings.append(
            {
                "level": "ok" if n <= 1 else "info",
                "title": f"{n} hop(s) away",
                "detail": "1 hop = same local network segment as you." if n <= 1 else "Traffic crosses routers to reach this device; it's on a different subnet.",
            }
        )
    return {"findings": findings, "ports": ports}


def describe_mac(mac: str, vendor: str = "") -> str:
    mac = (mac or "").lower()
    try:
        first = int(mac.split(":")[0], 16)
    except (ValueError, IndexError):
        return "No MAC available."
    local = bool(first & 0x02)
    if mac.startswith("02:42:"):
        return "02:42:xx is the prefix Docker gives its virtual container interfaces — this is a container on this machine, not a physical device."
    if local:
        return (
            "This is a PRIVATE / RANDOMIZED MAC (the 'locally administered' bit is set). Modern iPhones, Android phones, "
            "Windows and macOS invent a fake MAC per Wi-Fi network for privacy, so the manufacturer can't be looked up. "
            "It's most likely a phone, tablet or laptop."
        )
    v = vendor or lookup_mac_vendor(mac)
    if v:
        return f"The first half (OUI) {mac[:8]} is registered to {v}. That tells you who built the network chip — usually, but not always, the device maker."
    return f"The OUI {mac[:8]} isn't in RADAR's vendor table. Try the IEEE lookup at https://regauth.standards.ieee.org/"


# ---------------------------------------------------------------------------
# Runners
# ---------------------------------------------------------------------------

def _reverse_dns_blocking(target: str) -> str:
    dig = shutil.which("dig")
    if dig:
        try:
            r = subprocess.run([dig, "-x", target, "+short", "+time=2", "+tries=1"], capture_output=True, text=True, timeout=5, check=False)
            first = (r.stdout or "").strip().splitlines()
            if first and not first[0].startswith(";"):
                return first[0].rstrip(".")
        except Exception:
            pass
    return ""


def _run_names(target: str) -> Dict[str, Any]:
    from backend.collectors.passive_lan import query_netbios_name
    from backend.collectors.topology import collect_mdns_cache

    lines: List[str] = []
    names: Dict[str, str] = {}
    rdns = _reverse_dns_blocking(target) or resolve_hostname_fast(target)
    names["reverse_dns"] = rdns or ""
    lines.append(f"Reverse DNS (PTR)  : {rdns or '(no record)'}")
    mdns_name = ""
    ar = shutil.which("avahi-resolve")
    if ar:
        try:
            r = subprocess.run([ar, "-a", target], capture_output=True, text=True, timeout=5, check=False)
            parts = (r.stdout or "").split()
            if len(parts) >= 2:
                mdns_name = parts[1]
        except Exception:
            pass
    if not mdns_name:
        mdns_name = collect_mdns_cache().get(target, {}).get("hostname", "")
    names["mdns"] = mdns_name
    lines.append(f"mDNS / Bonjour     : {mdns_name or '(no answer)'}")
    try:
        nb = query_netbios_name(target) or ""
    except Exception:
        nb = ""
    names["netbios"] = nb
    lines.append(f"NetBIOS (UDP 137)  : {nb or '(no answer)'}")
    best = mdns_name or nb or rdns
    findings = [
        {
            "level": "ok" if best else "info",
            "title": f"Best name: {best}" if best else "Device didn't announce a name",
            "detail": (
                "A self-chosen name is usually the strongest identity clue (e.g. 'Galaxy-S23', 'HP-LaserJet')."
                if best
                else "Silence is common for phones with privacy features and IoT gadgets. Try Service Detection or Safe Scripts next."
            ),
        }
    ]
    return {"ok": True, "raw_output": "\n".join(lines), "names": names, "hostname": best, "findings": findings, "ports": []}


def run_lab_scan(profile_id: str, ip: str) -> Dict[str, Any]:
    started = time.time()
    if profile_id not in SCAN_PROFILES:
        return {"ok": False, "error": f"unknown scan profile '{profile_id}'"}
    target = _validate_target(ip)
    if not target:
        return {"ok": False, "error": f"invalid or unscannable target: {ip}"}
    prof = SCAN_PROFILES[profile_id]
    priv = raw_privilege_status()
    command = build_command_preview(profile_id, target, priv)
    base = {"profile": profile_id, "profile_name": prof["name"], "ip": target, "command": command, "started_at": started}

    if prof["tool"] == "builtin":
        res = _run_names(target)
        return {**base, **res, "duration_s": round(time.time() - started, 1)}

    tool_bin = shutil.which(prof["tool"])
    if not tool_bin:
        return {**base, "ok": False, "error": f"{prof['tool']} is not installed (try: sudo apt install {prof['tool']})"}

    if prof["needs_raw"] and not priv["raw_ok"]:
        return {
            **base,
            "ok": False,
            "needs_privilege": True,
            "error": "This scan needs raw-socket permission.",
            "explanation": priv["explanation"],
            "enable_hint": priv["enable_hint"],
        }

    if prof["tool"] == "tracepath":
        try:
            r = subprocess.run([tool_bin, *prof["args"], target], capture_output=True, text=True, timeout=prof["timeout"], check=False)
            raw = (r.stdout or "") + (r.stderr or "")
        except subprocess.TimeoutExpired as exc:
            raw = (exc.stdout or b"").decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        hops = parse_tracepath(raw)
        built = build_findings(profile_id, {"hops": hops}, target)
        return {**base, "ok": True, "raw_output": raw[-8000:], "hops": hops, **built, "duration_s": round(time.time() - started, 1)}

    with tempfile.NamedTemporaryFile(prefix="radar_lab_", suffix=".xml", delete=False) as tf:
        xml_path = tf.name
    cmd = [tool_bin, *_effective_args(profile_id, priv), "-oX", xml_path, "-oN", "-", target]
    timed_out = False
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=prof["timeout"], check=False)
        raw = r.stdout or ""
        err = (r.stderr or "").strip()
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        raw = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = f"scan stopped after {prof['timeout']}s time limit"
    try:
        with open(xml_path, "r", encoding="utf-8", errors="replace") as fh:
            xml_text = fh.read()
    except OSError:
        xml_text = ""
    finally:
        try:
            os.unlink(xml_path)
        except OSError:
            pass

    parsed = parse_lab_nmap_xml(xml_text)
    if not parsed.get("hostname"):
        parsed["hostname"] = resolve_hostname_fast(target)
    built = build_findings(profile_id, parsed, target)
    if "requires root" in err.lower() or "privileges" in err.lower():
        return {**base, "ok": False, "needs_privilege": True, "error": err[:400], "enable_hint": priv["enable_hint"], "explanation": priv["explanation"], "raw_output": raw[-8000:]}
    ok = bool(xml_text.strip()) or bool(raw.strip())
    return {
        **base,
        "ok": ok,
        "timed_out": timed_out,
        "error": err[:400] if (not ok or timed_out) else "",
        "warnings": err[:400] if ok and err and not timed_out else "",
        "raw_output": raw[-12000:],
        "status": parsed.get("status"),
        "latency_ms": parsed.get("latency_ms"),
        "mac": parsed.get("mac"),
        "vendor": parsed.get("vendor"),
        "hostname": parsed.get("hostname"),
        "os_matches": parsed.get("os_matches"),
        "os_guess": (parsed.get("os_matches") or [{}])[0].get("name", ""),
        "uptime": parsed.get("uptime"),
        "host_scripts": parsed.get("host_scripts"),
        "hops": parsed.get("hops"),
        "closed_count": parsed.get("closed_count"),
        "filtered_count": parsed.get("filtered_count"),
        **built,
        "duration_s": round(time.time() - started, 1),
    }


# ---------------------------------------------------------------------------
# "What is this device?" lesson
# ---------------------------------------------------------------------------

_STATE_MEANING = {
    "REACHABLE": "Your computer exchanged packets with it within the last few seconds — it's definitely online.",
    "STALE": "Your computer knew its MAC recently but hasn't talked to it lately. Probably still online; Linux just hasn't re-checked.",
    "DELAY": "Linux is about to re-verify this neighbor.",
    "PROBE": "Linux is actively re-verifying this neighbor right now.",
    "OFFLINE": "Seen in the past, but not in the latest sweep. It left, went to sleep, or changed IP/MAC.",
    "GATEWAY": "This is your default route — the router that carries your traffic off the local network.",
    "FAILED": "Linux asked 'who has this IP?' and nobody answered.",
}

_TYPE_MEANING = {
    "router": "Routers connect your network to the internet and hand out IP addresses (DHCP). Everything you send off-LAN passes through it.",
    "pc": "A computer — laptop, desktop or server. These run the most software and therefore have the most to examine.",
    "phone": "A phone or tablet. They usually expose no ports at all and use private (randomized) MACs, so they're hard to identify — by design.",
    "tv": "A smart TV / streamer / speaker. They typically expose casting (8008/8009), AirPlay (7000) or DIAL/UPnP services.",
    "iot": "An Internet-of-Things gadget (plug, camera, bulb, hub). Small, rarely updated, and a common weak spot on home networks.",
    "printer": "A printer. Usually exposes IPP (631), raw printing (9100) and a web admin page (80/443).",
    "network": "Network infrastructure — an access point, switch or mesh node.",
    "unknown": "RADAR doesn't have enough clues yet. Run Name Lookups, then Service Detection to learn more.",
}


def explain_device(node: Dict[str, Any]) -> Dict[str, Any]:
    """Return a teaching card for a topology node: what it is, why RADAR thinks so, what to try next."""
    role = node.get("role", "")
    dtype = (node.get("device_type") or ("router" if role == "gateway" else "unknown")).lower()
    mac = node.get("mac", "")
    vendor = node.get("vendor", "")
    ports = node.get("ports") or []
    clues: List[str] = []
    if node.get("hostname") and node.get("hostname") != node.get("ip"):
        clues.append(f"It calls itself '{node['hostname']}'.")
    if mac:
        clues.append(describe_mac(mac, vendor))
    if ports:
        clues.append("Open ports: " + ", ".join(f"{p.get('port')}/{p.get('service') or '?'}" for p in ports[:8]) + ".")
    if node.get("ssdp_server"):
        clues.append(f"It announces itself via UPnP as '{node['ssdp_server']}'.")
    if node.get("os_guess"):
        clues.append(f"OS fingerprint suggests {node['os_guess']}.")
    if not clues:
        clues.append("Only its IP address is known so far.")

    if role == "host":
        summary = "This is YOUR computer — the one running RADAR. Everything else on the map is seen from here."
    elif role == "gateway":
        summary = _TYPE_MEANING["router"]
    elif role == "container":
        summary = "A Docker container running on this machine. It lives on a virtual bridge network inside your computer, not on the physical LAN."
    elif role == "app_egress":
        summary = "A program on THIS machine and the internet servers it is currently talking to (outbound connections)."
    elif role in ("external",):
        summary = "A server on the internet your machine is connected to. You can look up who owns it (RDAP) rather than port-scanning it."
    elif role in ("inbound", "threat"):
        summary = "Something connecting IN to your machine. Check whether you expected it."
    else:
        summary = _TYPE_MEANING.get(dtype, _TYPE_MEANING["unknown"])

    next_steps: List[str] = []
    if role in ("lan", "gateway"):
        if not node.get("hostname") or node.get("hostname") == node.get("ip"):
            next_steps.append("names")
        if not node.get("scanned_at"):
            next_steps.append("quick")
        elif ports and not any(p.get("product") for p in ports):
            next_steps.append("services")
        if ports:
            next_steps.append("scripts")
        next_steps.append("os")
    return {
        "summary": summary,
        "type_meaning": _TYPE_MEANING.get(dtype, ""),
        "state_meaning": _STATE_MEANING.get((node.get("state") or "").upper(), ""),
        "clues": clues,
        "suggested_scans": next_steps[:3],
    }
