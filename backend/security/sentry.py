"""Home Sentry: catch devices probing THIS machine while RADAR is left running.

Two always-on sensors (no root needed):

1. Decoy port tripwires — RADAR listens on attractive ports that nothing on this
   machine legitimately uses (alt-SSH, Telnet-alt, RDP, VNC, databases, ADB…).
   No legitimate device ever connects to them, so any connection is a probe;
   three or more different decoys from one IP inside two minutes is a port scan.
2. Inbound connection watcher — notices remote devices connecting to the REAL
   services this machine exposes on all interfaces.

Each detection is handed to an `on_detection` callback which records it through
the normal threat pipeline (events → actor score → auto-enforce → alerts).
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import time
from collections import deque
from typing import Any, Awaitable, Callable, Deque, Dict, List, Optional, Set, Tuple

import psutil

# port -> (service it pretends to be, banner sent on connect or None)
DECOY_PORTS: Dict[int, Tuple[str, Optional[bytes]]] = {
    2222: ("ssh-alt", b"SSH-2.0-OpenSSH_7.4\r\n"),
    2323: ("telnet-alt", b"\r\nBusyBox v1.24.1 built-in shell\r\nlogin: "),
    3389: ("rdp", None),
    5900: ("vnc", b"RFB 003.008\n"),
    1433: ("mssql", None),
    3306: ("mysql", None),
    5432: ("postgresql", None),
    6379: ("redis", None),
    9200: ("elasticsearch", None),
    27017: ("mongodb", None),
    5555: ("android-adb", None),
    7547: ("tr-069", None),
    8888: ("http-alt", b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"admin\"\r\nContent-Length: 0\r\n\r\n"),
}

SCAN_WINDOW_S = 120
SCAN_DISTINCT_PORTS = 3
PROBE_DEDUPE_S = 600
INBOUND_DEDUPE_S = 1800
WATCH_INTERVAL_S = 4


def _is_ignorable(ip: str, self_ips: Set[str]) -> bool:
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return True
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_loopback or a.is_unspecified or str(a) in self_ips


def _local_ips() -> Set[str]:
    ips: Set[str] = set()
    try:
        for addrs in psutil.net_if_addrs().values():
            for ad in addrs:
                if ad.family in (socket.AF_INET, socket.AF_INET6):
                    ips.add(ad.address.split("%")[0])
    except Exception:
        pass
    return ips


class HostSentry:
    def __init__(self, on_detection: Callable[[Dict[str, Any]], Awaitable[None]]) -> None:
        self._on_detection = on_detection
        self._servers: Dict[int, asyncio.base_events.Server] = {}
        self._skipped: Dict[int, str] = {}
        self._watch_task: Optional[asyncio.Task] = None
        self._self_ips: Set[str] = set()
        self._hits: Deque[Dict[str, Any]] = deque(maxlen=300)
        self._per_ip: Dict[str, Deque[Tuple[float, int]]] = {}
        self._last_probe_event: Dict[Tuple[str, int], float] = {}
        self._last_scan_event: Dict[str, float] = {}
        self._inbound_seen: Dict[Tuple[str, int], float] = {}
        self.started_at: Optional[float] = None
        self.counters = {"decoy_hits": 0, "scans": 0, "inbound": 0, "ignored_self": 0}

    # ---------------- lifecycle ----------------

    async def start(self) -> None:
        if self.started_at:
            return
        self._self_ips = _local_ips()
        listening = self._listening_ports()
        for port, (svc, banner) in DECOY_PORTS.items():
            if port in listening:
                self._skipped[port] = "a real service already uses this port"
                continue
            try:
                srv = await asyncio.start_server(
                    lambda r, w, p=port, s=svc, b=banner: self._handle(r, w, p, s, b),
                    host="0.0.0.0",
                    port=port,
                    reuse_address=True,
                )
                self._servers[port] = srv
            except OSError as exc:
                self._skipped[port] = exc.strerror or str(exc)
        self._watch_task = asyncio.create_task(self._watch_inbound())
        self.started_at = time.time()

    async def stop(self) -> None:
        for srv in self._servers.values():
            srv.close()
        for srv in self._servers.values():
            try:
                await srv.wait_closed()
            except Exception:
                pass
        self._servers.clear()
        if self._watch_task:
            self._watch_task.cancel()
            try:
                await self._watch_task
            except asyncio.CancelledError:
                pass
        self.started_at = None

    def status(self) -> Dict[str, Any]:
        return {
            "active": bool(self.started_at),
            "started_at": self.started_at,
            "decoys_listening": [{"port": p, "service": DECOY_PORTS[p][0]} for p in sorted(self._servers)],
            "decoys_skipped": [{"port": p, "service": DECOY_PORTS[p][0], "why": w} for p, w in sorted(self._skipped.items())],
            "inbound_watcher": bool(self._watch_task and not self._watch_task.done()),
            "counters": dict(self.counters),
            "recent_hits": list(self._hits)[-40:][::-1],
            "self_ips": sorted(i for i in self._self_ips if ":" not in i),
        }

    def clear_recent(self, simulated_only: bool = False) -> None:
        if not simulated_only:
            self._hits.clear()
            self._per_ip.clear()
            self._last_probe_event.clear()
            self._last_scan_event.clear()
            self._inbound_seen.clear()
            self.counters = {k: 0 for k in self.counters}
            return
        sim_ips = {"198.51.100.77", "203.0.113.42"}
        kept = []
        removed_count = 0
        for h in self._hits:
            if h.get("simulated"):
                if h.get("ip"):
                    sim_ips.add(str(h["ip"]))
                removed_count += 1
            else:
                kept.append(h)
        self._hits = deque(kept, maxlen=200)
        for ip in sim_ips:
            self._per_ip.pop(ip, None)
        for d in (self._last_probe_event, self._last_scan_event):
            for k in [k for k in d if k in sim_ips or (isinstance(k, tuple) and k and k[0] in sim_ips)]:
                d.pop(k, None)
        self.counters["simulated"] = 0
        self.counters["total"] = max(0, self.counters.get("total", 0) - removed_count)

    # ---------------- decoy tripwires ----------------

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, port: int, svc: str, banner: Optional[bytes]) -> None:
        peer = writer.get_extra_info("peername") or ("", 0)
        ip = str(peer[0]).split("%")[0]
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        sample = b""
        try:
            if _is_ignorable(ip, self._self_ips):
                self.counters["ignored_self"] += 1
                return
            if banner:
                writer.write(banner)
                await writer.drain()
            try:
                sample = await asyncio.wait_for(reader.read(512), timeout=4.0)
            except (asyncio.TimeoutError, ConnectionError):
                pass
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass
        if not ip or _is_ignorable(ip, self._self_ips):
            return
        await self.record_decoy_hit(ip, port, svc, sample)

    async def record_decoy_hit(self, ip: str, port: int, svc: str, sample: bytes = b"", simulated: bool = False) -> None:
        now = time.time()
        self.counters["decoy_hits"] += 1
        text = sample.decode("latin-1", errors="replace")[:300]
        printable = "".join(ch if 32 <= ord(ch) < 127 or ch in "\r\n\t" else "." for ch in text)
        self._hits.append({"ts": now, "ip": ip, "port": port, "service": svc, "sample": printable, "simulated": simulated})
        dq = self._per_ip.setdefault(ip, deque(maxlen=200))
        dq.append((now, port))
        while dq and now - dq[0][0] > SCAN_WINDOW_S:
            dq.popleft()
        distinct = sorted({p for _, p in dq})

        if len(distinct) >= SCAN_DISTINCT_PORTS and now - self._last_scan_event.get(ip, 0) > PROBE_DEDUPE_S:
            self._last_scan_event[ip] = now
            self.counters["scans"] += 1
            await self._emit(
                {
                    "ip": ip,
                    "category": "port_scan",
                    "severity": "high",
                    "score_delta": 45,
                    "port": port,
                    "service": svc,
                    "details": f"{ip} touched {len(distinct)} decoy ports within {SCAN_WINDOW_S}s: {', '.join(map(str, distinct))}",
                    "raw_sample": printable,
                    "simulated": simulated,
                }
            )
            return
        if now - self._last_probe_event.get((ip, port), 0) > PROBE_DEDUPE_S:
            self._last_probe_event[(ip, port)] = now
            await self._emit(
                {
                    "ip": ip,
                    "category": "port_probe",
                    "severity": "medium",
                    "score_delta": 25,
                    "port": port,
                    "service": svc,
                    "details": f"{ip} connected to decoy port {port} ({svc}) — nothing legitimate listens there"
                    + (f"; it sent: {printable[:80]!r}" if printable.strip() else ""),
                    "raw_sample": printable,
                    "simulated": simulated,
                }
            )

    async def _emit(self, det: Dict[str, Any]) -> None:
        try:
            await self._on_detection(det)
        except Exception:
            pass

    # ---------------- inbound connection watcher ----------------

    @staticmethod
    def _listening_ports() -> Set[int]:
        try:
            return {c.laddr.port for c in psutil.net_connections(kind="inet") if c.status == psutil.CONN_LISTEN and c.laddr}
        except Exception:
            return set()

    async def _watch_inbound(self) -> None:
        last_self_ip_refresh = time.time()
        while True:
            try:
                await asyncio.sleep(WATCH_INTERVAL_S)
                now = time.time()
                if now - last_self_ip_refresh >= 60.0:
                    self._self_ips = await asyncio.to_thread(_local_ips)
                    last_self_ip_refresh = now
                conns = await asyncio.to_thread(psutil.net_connections, "inet")
                exposed: Dict[int, str] = {}
                for c in conns:
                    if c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.ip in ("0.0.0.0", "::"):
                        exposed[c.laddr.port] = c.laddr.ip
                now = time.time()
                for c in conns:
                    if not c.raddr or not c.laddr:
                        continue
                    lport = c.laddr.port
                    if lport in self._servers or lport not in exposed:
                        continue  # decoys handled above; only watch real exposed services
                    if c.status not in (psutil.CONN_ESTABLISHED, psutil.CONN_SYN_RECV):
                        continue
                    rip = str(c.raddr.ip).split("%")[0]
                    if rip.startswith("::ffff:"):
                        rip = rip[7:]
                    if _is_ignorable(rip, self._self_ips):
                        continue
                    try:
                        if ipaddress.ip_address(rip) in ipaddress.ip_network("172.16.0.0/12"):
                            continue  # docker bridges talking to the host
                    except ValueError:
                        continue
                    key = (rip, lport)
                    if now - self._inbound_seen.get(key, 0) < INBOUND_DEDUPE_S:
                        continue
                    self._inbound_seen[key] = now
                    self.counters["inbound"] += 1
                    proc = ""
                    try:
                        if c.pid:
                            proc = psutil.Process(c.pid).name()
                    except Exception:
                        pass
                    half_open = c.status == psutil.CONN_SYN_RECV
                    await self._emit(
                        {
                            "ip": rip,
                            "category": "inbound_connection",
                            "severity": "low",
                            "score_delta": 8 if half_open else 3,
                            "port": lport,
                            "service": proc,
                            "details": f"{rip} {'started (half-open)' if half_open else 'opened'} a connection to real service port {lport}"
                            + (f" ({proc})" if proc else "")
                            + " on this machine",
                            "raw_sample": "",
                            "simulated": False,
                        }
                    )
            except asyncio.CancelledError:
                raise
            except Exception:
                await asyncio.sleep(WATCH_INTERVAL_S)
