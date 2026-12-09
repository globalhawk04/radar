"""RADAR FastAPI Control Plane: System Telemetry, Threat Engine, Honeypot Jail & WebSocket Stream."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import hmac
import ipaddress
import os
import random
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend.collectors.docker_col import collect_docker_overview, get_container_logs
from backend.collectors.fingerprint import build_device_profile, fetch_ssdp_device_info, probe_service_banners
from backend.collectors.net_intel import check_tls_targets, collect_dns_activity
from backend.collectors.oss_tools import get_oss_tools_status, parse_suricata_eve_line, run_passive_capture, run_trivy_scan
from backend.collectors.network import (
    collect_journal_logs,
    collect_lan_neighbors,
    collect_sockets,
    discover_lan_hosts,
)
from backend.collectors.autolab import AutoLab
from backend.collectors.scan_lab import explain_device, list_scan_profiles, run_lab_scan, SCAN_PROFILES
from backend.collectors.passive_lan import discover_ssdp_devices, get_cached_ssdp_devices, quick_probe_lan_host
from backend.collectors.system import (
    collect_gpu_metrics,
    collect_processes,
    collect_system_metrics,
    record_telemetry_point,
)
from backend.collectors.topology import (
    build_network_topology,
    collect_host_network_context,
    collect_mdns_cache,
    run_arp_scan,
    scan_host_ports,
)
from backend.config import settings
from backend.security.containment import ContainmentManager
from backend.security.detector import ThreatDetector, resolve_client_ip
from backend.security.digest import build_security_digest
from backend.security.explainer import (
    explain_actor,
    explain_alert,
    explain_docker_container,
    explain_honeypot_hit,
    explain_process_anomaly,
    explain_socket_anomaly,
    explain_threat_event,
    get_library_catalog,
    list_threat_guide,
)
from backend.security.forensics import (
    build_incident_bundle_zip,
    delete_yara_rule,
    list_yara_rules,
    save_yara_rule,
    test_yara_rule,
)
from backend.security.host_guard import (
    DEFAULT_FIM_PATHS,
    collect_host_baseline,
    compute_fim_hashes,
    diff_baselines,
    diff_fim_hashes,
    scan_auth_logs,
)
from backend.security.sentry import DECOY_PORTS, HostSentry
from backend.security.honeypot import handle_honeypot_request, handle_tarpit_response
from backend.security.notifier import send_webhook_alert
from backend.security.payload_decoder import build_actor_storyline
from backend.security.reporting import build_abuse_report, enrich_ip, submit_to_abuseipdb
from backend.storage import RadarStorage


FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

storage = RadarStorage(settings.db_path)
detector = ThreatDetector(storage)
containment = ContainmentManager(storage)


def _apply_persisted_settings(st: RadarStorage) -> None:
    persisted = st.get_persisted_settings()
    if not persisted:
        return
    if "firewall_armed" in persisted:
        settings.firewall_armed = bool(persisted["firewall_armed"])
    if "auto_enforce" in persisted:
        settings.auto_enforce = bool(persisted["auto_enforce"])
    if isinstance(persisted.get("allowlist_cidrs"), list):
        settings.allowlist_cidrs = [str(c) for c in persisted["allowlist_cidrs"] if str(c).strip()]
    if "bg_scan_enabled" in persisted:
        settings.bg_scan_enabled = bool(persisted["bg_scan_enabled"])
    if "bg_scan_interval" in persisted:
        settings.bg_scan_interval = max(10, min(3600, int(persisted["bg_scan_interval"])))
    if "alert_ignore_random_mac" in persisted:
        settings.alert_ignore_random_mac = bool(persisted["alert_ignore_random_mac"])
    if "webhook_url" in persisted:
        settings.webhook_url = str(persisted["webhook_url"] or "").strip()
    if "router_lease_source" in persisted:
        settings.router_lease_source = str(persisted["router_lease_source"] or "").strip()


_apply_persisted_settings(storage)

_BG_SCAN_STATUS: Dict[str, Any] = {"running": False, "last_run": None, "last_live_count": 0}


def _dispatch_webhook_alerts(alerts: List[Dict[str, Any]]) -> None:
    if not settings.webhook_url or not alerts:
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    for al in alerts:
        if al.get("severity") in ("critical", "high", "medium") or al.get("category") == "new_lan_device":
            loop.create_task(send_webhook_alert(settings.webhook_url, al))


async def _background_scan_loop() -> None:
    while True:
        try:
            await asyncio.sleep(max(10, settings.bg_scan_interval))
            if not settings.bg_scan_enabled:
                _BG_SCAN_STATUS["running"] = False
                continue
            _BG_SCAN_STATUS["running"] = True
            res = await _run_full_scan_core(cidr=None, iface=None, auto_probe=False)
            _BG_SCAN_STATUS["last_run"] = res.get("scanned_cidr") or "LAN"
            _BG_SCAN_STATUS["last_live_count"] = res.get("live_count", 0)
        except asyncio.CancelledError:
            _BG_SCAN_STATUS["running"] = False
            raise
        except Exception:
            _BG_SCAN_STATUS["running"] = False


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _apply_persisted_settings(storage)
    bg_task: Optional[asyncio.Task[Any]] = None
    if not os.environ.get("PYTEST_CURRENT_TEST"):
        bg_task = asyncio.create_task(_background_scan_loop())
        if os.environ.get("RADAR_SENTRY", "1") == "1":
            await sentry.start()
    try:
        yield
    finally:
        await sentry.stop()
        if bg_task is not None:
            bg_task.cancel()
            try:
                await bg_task
            except asyncio.CancelledError:
                pass


app = FastAPI(title="RADAR Security & System Control Plane", version="1.0.0", lifespan=lifespan)

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


def _extract_token(request: Request, query_token: Optional[str] = None) -> str:
    header_tok = request.headers.get("x-radar-token", "").strip()
    if header_tok:
        return header_tok
    auth_hdr = request.headers.get("authorization", "").strip()
    if auth_hdr.lower().startswith("bearer "):
        return auth_hdr[7:].strip()
    if query_token:
        return query_token.strip()
    cookie_tok = request.cookies.get("radar_token", "").strip()
    return cookie_tok


def require_auth(request: Request, token: Optional[str] = Query(default=None)) -> str:
    supplied = _extract_token(request, token)
    if not supplied or not hmac.compare_digest(supplied, settings.api_token):
        raise HTTPException(status_code=401, detail="Invalid or missing RADAR token")
    return supplied


# --- Pydantic Models ---

class SensorEventIn(BaseModel):
    site: str = Field(default="website", max_length=64)
    site_url: str = Field(default="", max_length=256)
    peer_ip: str = Field(..., max_length=64)
    x_forwarded_for: Optional[str] = Field(default=None, max_length=256)
    x_real_ip: Optional[str] = Field(default=None, max_length=64)
    method: str = Field(default="GET", max_length=16)
    path: str = Field(default="/", max_length=512)
    query: str = Field(default="", max_length=512)
    status_code: int = Field(default=200)
    user_agent: str = Field(default="", max_length=256)
    body_sample: str = Field(default="", max_length=2048)
    canary_triggered: bool = False


class ActionIn(BaseModel):
    ip: str
    action: str
    reason: str = "manual_dashboard"
    ttl_seconds: int = Field(default=3600, ge=0, le=86400 * 30)


class SettingsPatchIn(BaseModel):
    firewall_armed: Optional[bool] = None
    auto_enforce: Optional[bool] = None
    allowlist_cidr_add: Optional[str] = None
    bg_scan_enabled: Optional[bool] = None
    bg_scan_interval: Optional[int] = Field(default=None, ge=10, le=3600)
    alert_ignore_random_mac: Optional[bool] = None
    webhook_url: Optional[str] = Field(default=None, max_length=512)
    router_lease_source: Optional[str] = Field(default=None, max_length=512)


class AlertAckIn(BaseModel):
    id: Optional[int] = None


class WebhookTestIn(BaseModel):
    url: Optional[str] = Field(default=None, max_length=512)


class PruneLanIn(BaseModel):
    max_age_hours: float = Field(default=24.0, ge=0.0, le=24.0 * 365)
    keep_trusted: bool = True


class LanScanIn(BaseModel):
    cidr: Optional[str] = None


class HostScanIn(BaseModel):
    ip: str = Field(..., max_length=64)
    top_ports: int = Field(default=100, ge=10, le=1000)


class ArpScanIn(BaseModel):
    iface: Optional[str] = Field(default=None, max_length=32)


class LanDeviceMetaIn(BaseModel):
    ip: str = Field(..., max_length=64)
    mac: str = Field(..., max_length=32)
    trusted: Optional[bool] = None
    label: Optional[str] = Field(default=None, max_length=80)
    device_type: Optional[str] = Field(default=None, max_length=32)


class FullScanIn(BaseModel):
    cidr: Optional[str] = None
    iface: Optional[str] = Field(default=None, max_length=32)
    auto_probe: bool = False


class ProbeLiveIn(BaseModel):
    ips: Optional[List[str]] = None
    limit: int = Field(default=16, ge=1, le=64)


class TrivyScanIn(BaseModel):
    image: str = Field(..., min_length=1, max_length=256)


class EveIngestIn(BaseModel):
    lines: List[str] = Field(default_factory=list, max_length=500)


class AbuseReportSubmitIn(BaseModel):
    comment: Optional[str] = None
    categories: List[int] = Field(default_factory=lambda: [18, 21])


# --- UI Entry ---

@app.get("/", response_class=HTMLResponse)
async def serve_dashboard(request: Request, response: Response, token: Optional[str] = Query(default=None)):
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        return HTMLResponse("<h1>RADAR UI missing</h1>", status_code=404)
    file_resp = FileResponse(index_path)
    if token and hmac.compare_digest(token.strip(), settings.api_token):
        file_resp.set_cookie(
            key="radar_token",
            value=settings.api_token,
            httponly=True,
            samesite="strict",
            path="/",
        )
    return file_resp


@app.get("/api/health")
async def health():
    return {"ok": True, "service": "radar"}


@app.post("/api/auth/verify")
async def verify_token(request: Request, response: Response, tok: str = Depends(require_auth)):
    response.set_cookie(
        key="radar_token",
        value=tok,
        httponly=True,
        samesite="strict",
        path="/",
    )
    return {"ok": True}


# --- Phase 1: System, GPU, Processes, Docker, Network, Logs ---

def _record_host_anomalies(proc_m: Dict[str, Any], docker_m: Dict[str, Any]) -> List[Dict[str, Any]]:
    new_alerts: List[Dict[str, Any]] = []
    for anom in proc_m.get("anomalies", [])[:15]:
        flags = ",".join(anom.get("flags", []))
        if not flags:
            continue
        al = storage.record_security_alert(
            source="host",
            severity="high",
            category=f"proc_{anom['flags'][0]}",
            subject=f"{anom.get('name', 'proc')}:{anom.get('pid', '?')}",
            details=f"PID {anom.get('pid')} ({anom.get('name')}, parent={anom.get('parent_name')}) flagged [{flags}]: {anom.get('cmdline', '')[:180]}",
            dedupe_seconds=900,
        )
        if al:
            new_alerts.append(al)

    for ctr in docker_m.get("containers", []):
        flags = [f for f in ctr.get("security_flags", []) if f in ("privileged", "docker_sock_mounted")]
        if not flags:
            continue
        al = storage.record_security_alert(
            source="docker",
            severity="medium",
            category="docker_posture_risk",
            subject=ctr.get("name") or ctr.get("id", "container"),
            details=f"Container {ctr.get('name')} running with {', '.join(flags)}",
            dedupe_seconds=3600,
        )
        if al:
            new_alerts.append(al)
    return new_alerts


async def _collect_snapshot_payload(proc_limit: int = 80) -> Dict[str, Any]:
    sys_m, gpu_m, proc_m, docker_m, sock_m, neigh_m, host_ctx = await asyncio.gather(
        asyncio.to_thread(collect_system_metrics),
        asyncio.to_thread(collect_gpu_metrics),
        asyncio.to_thread(collect_processes, proc_limit),
        asyncio.to_thread(collect_docker_overview),
        asyncio.to_thread(collect_sockets),
        asyncio.to_thread(collect_lan_neighbors),
        asyncio.to_thread(collect_host_network_context),
    )
    new_alerts: List[Dict[str, Any]] = []
    lan_devices = storage.sync_lan_devices(
        neigh_m.get("devices", []),
        emit_alerts=True,
        ignore_random_mac=settings.alert_ignore_random_mac,
        new_alerts_out=new_alerts,
    )
    new_alerts.extend(_record_host_anomalies(proc_m, docker_m))
    _dispatch_webhook_alerts(new_alerts)
    history = record_telemetry_point(sys_m, gpu_m)
    actors = storage.list_actors(60)
    host_scans = storage.list_host_scans()
    topology = build_network_topology(
        host_ctx=host_ctx,
        lan_devices=lan_devices,
        sockets=sock_m,
        docker_overview=docker_m,
        actors=actors,
        host_scans=host_scans,
    )
    alerts = storage.list_security_alerts(limit=60)
    _enrich_snapshot_explanations(proc_m, docker_m, sock_m, alerts)
    return {
        "system": sys_m,
        "gpu": gpu_m,
        "history": history,
        "processes": proc_m,
        "docker": docker_m,
        "sockets": sock_m,
        "lan": {
            "available": neigh_m.get("available", False),
            "devices": lan_devices,
            "gateways": host_ctx.get("gateways", []),
            "bg_scan": {
                "enabled": settings.bg_scan_enabled,
                "interval": settings.bg_scan_interval,
                **_BG_SCAN_STATUS,
            },
        },
        "topology": topology,
        "alerts": alerts,
    }


@app.get("/api/system/snapshot", dependencies=[Depends(require_auth)])
async def system_snapshot():
    return await _collect_snapshot_payload(80)


@app.get("/api/docker/{container_id}/logs", dependencies=[Depends(require_auth)])
async def docker_logs(container_id: str, tail: int = Query(default=120, ge=10, le=500)):
    return await asyncio.to_thread(get_container_logs, container_id, tail)


@app.get("/api/logs/journal", dependencies=[Depends(require_auth)])
async def journal_logs(limit: int = Query(default=80, ge=10, le=300), unit: Optional[str] = None):
    return await asyncio.to_thread(collect_journal_logs, limit, unit)


@app.get("/api/network/topology", dependencies=[Depends(require_auth)])
async def network_topology():
    sock_m, docker_m, neigh_m, host_ctx = await asyncio.gather(
        asyncio.to_thread(collect_sockets),
        asyncio.to_thread(collect_docker_overview),
        asyncio.to_thread(collect_lan_neighbors),
        asyncio.to_thread(collect_host_network_context),
    )
    lan_devices = storage.sync_lan_devices(neigh_m.get("devices", []))
    host_scans = storage.list_host_scans()
    topology = build_network_topology(
        host_ctx=host_ctx,
        lan_devices=lan_devices,
        sockets=sock_m,
        docker_overview=docker_m,
        actors=storage.list_actors(60),
        host_scans=host_scans,
    )
    return {"topology": topology, "host": host_ctx, "scans": host_scans}


@app.post("/api/network/lan-scan", dependencies=[Depends(require_auth)])
async def lan_scan(body: LanScanIn):
    res = await asyncio.to_thread(discover_lan_hosts, body.cidr)
    if res.get("ok"):
        cidrs = res.get("scanned_cidrs") or ([res["scanned_cidr"]] if res.get("scanned_cidr") else None)
        new_alerts: List[Dict[str, Any]] = []
        res["devices"] = storage.sync_lan_devices(
            res.get("devices", []),
            scanned_cidrs=cidrs,
            emit_alerts=True,
            ignore_random_mac=settings.alert_ignore_random_mac,
            new_alerts_out=new_alerts,
        )
        _dispatch_webhook_alerts(new_alerts)
    return res


@app.post("/api/network/arp-scan", dependencies=[Depends(require_auth)])
async def arp_scan(body: ArpScanIn):
    res = await asyncio.to_thread(run_arp_scan, body.iface)
    if res.get("ok"):
        cidrs = res.get("scanned_cidrs") or (
            [res["scanned_cidr"]] if res.get("scanned_cidr") and res["scanned_cidr"] != "localnet" else None
        )
        new_alerts: List[Dict[str, Any]] = []
        res["devices"] = storage.sync_lan_devices(
            res.get("devices", []),
            scanned_cidrs=cidrs,
            emit_alerts=True,
            ignore_random_mac=settings.alert_ignore_random_mac,
            new_alerts_out=new_alerts,
        )
        _dispatch_webhook_alerts(new_alerts)
    return res


async def _probe_unscanned_live_hosts(devices: List[Dict[str, Any]], limit: int = 8) -> int:
    existing_scans = storage.list_host_scans()
    targets: List[str] = []
    for d in devices:
        ip = d.get("ip", "")
        if not ip or d.get("state") == "OFFLINE" or ip in existing_scans:
            continue
        targets.append(ip)
        if len(targets) >= limit:
            break
    if not targets:
        return 0
    results = await asyncio.gather(*(asyncio.to_thread(quick_probe_lan_host, ip) for ip in targets))
    probed = 0
    for r in results:
        if r.get("ok") and r.get("ip"):
            storage.save_host_scan(
                ip=r["ip"],
                ports=r.get("ports", []),
                raw_summary=r.get("raw_summary", ""),
            )
            probed += 1
    return probed


async def _run_full_scan_core(
    *,
    cidr: Optional[str] = None,
    iface: Optional[str] = None,
    auto_probe: bool = False,
) -> Dict[str, Any]:
    lan_res, arp_res = await asyncio.gather(
        asyncio.to_thread(discover_lan_hosts, cidr),
        asyncio.to_thread(run_arp_scan, iface),
    )
    merged_by_ip: Dict[str, Dict[str, Any]] = {}
    for src in (lan_res.get("devices", []), arp_res.get("devices", [])):
        for dev in src:
            ip = (dev.get("ip") or "").strip()
            if not ip:
                continue
            prev = merged_by_ip.get(ip, {})
            merged_by_ip[ip] = {
                **prev,
                **{k: v for k, v in dev.items() if v not in ("", None, False)},
                "ip": ip,
                "mac": (dev.get("mac") or prev.get("mac") or "").lower(),
                "is_gateway": bool(prev.get("is_gateway") or dev.get("is_gateway")),
            }

    scanned_cidrs: List[str] = []
    if lan_res.get("ok"):
        for c in lan_res.get("scanned_cidrs") or ([lan_res["scanned_cidr"]] if lan_res.get("scanned_cidr") else []):
            if c and c not in scanned_cidrs:
                scanned_cidrs.append(c)
    if arp_res.get("ok"):
        for c in arp_res.get("scanned_cidrs") or []:
            if c and c not in scanned_cidrs:
                scanned_cidrs.append(c)

    new_alerts: List[Dict[str, Any]] = []
    devices = storage.sync_lan_devices(
        list(merged_by_ip.values()),
        scanned_cidrs=scanned_cidrs or None,
        emit_alerts=True,
        ignore_random_mac=settings.alert_ignore_random_mac,
        new_alerts_out=new_alerts,
    )
    _dispatch_webhook_alerts(new_alerts)
    probed_count = 0
    if auto_probe:
        probed_count = await _probe_unscanned_live_hosts(devices, limit=6)

    live_count = sum(1 for d in devices if d.get("state") != "OFFLINE")
    return {
        "ok": bool(lan_res.get("ok") or arp_res.get("ok")),
        "lan_ok": bool(lan_res.get("ok")),
        "arp_ok": bool(arp_res.get("ok")),
        "scanned_cidr": lan_res.get("scanned_cidr") or arp_res.get("scanned_cidr") or "",
        "arp_error": "" if arp_res.get("ok") else arp_res.get("error", ""),
        "live_count": live_count,
        "probed_count": probed_count,
        "new_alerts": len(new_alerts),
        "devices": devices,
    }


@app.post("/api/network/full-scan", dependencies=[Depends(require_auth)])
async def full_network_scan(body: FullScanIn):
    return await _run_full_scan_core(cidr=body.cidr, iface=body.iface, auto_probe=body.auto_probe)


@app.post("/api/network/prune-lan", dependencies=[Depends(require_auth)])
async def prune_lan_history(body: PruneLanIn):
    removed = storage.prune_lan_devices(max_age_hours=body.max_age_hours, keep_trusted=body.keep_trusted)
    return {"ok": True, "removed": removed}


@app.post("/api/network/probe-live", dependencies=[Depends(require_auth)])
async def probe_live_hosts(body: ProbeLiveIn):
    if body.ips:
        targets = [ip.strip() for ip in body.ips if ip.strip()][: body.limit]
    else:
        devices = storage.sync_lan_devices([])
        scans = storage.list_host_scans()
        live = [d["ip"] for d in devices if d.get("ip") and d.get("state") != "OFFLINE"]
        # least-recently-scanned first, so repeated runs eventually cover every device
        live.sort(key=lambda ip: (scans.get(ip) or {}).get("scanned_at") or 0)
        targets = live[: body.limit]
    results = await asyncio.gather(*(asyncio.to_thread(quick_probe_lan_host, ip) for ip in targets))
    saved = []
    for r in results:
        if r.get("ok") and r.get("ip"):
            saved.append(
                storage.save_host_scan(
                    ip=r["ip"],
                    ports=r.get("ports", []),
                    raw_summary=r.get("raw_summary", ""),
                )
            )
    return {"ok": True, "probed": len(saved), "scans": saved}


@app.post("/api/network/host-scan", dependencies=[Depends(require_auth)])
async def host_scan(body: HostScanIn):
    res = await asyncio.to_thread(scan_host_ports, body.ip, body.top_ports)
    if res.get("ok") and res.get("ip"):
        saved = storage.save_host_scan(
            ip=res["ip"],
            hostname=res.get("hostname", ""),
            vendor=res.get("vendor", ""),
            ports=res.get("ports", []),
            os_guess=res.get("os_guess", ""),
            raw_summary=res.get("raw_summary", ""),
        )
        res["saved"] = saved
    return res


class LabScanIn(BaseModel):
    ip: str = Field(..., max_length=64)
    profile: str = Field(..., max_length=32)


_LAB_PORT_PROFILES = {"quick", "services", "scripts", "full_tcp", "os", "udp"}
_LAB_SEM = asyncio.Semaphore(4)


@app.get("/api/network/lab/profiles", dependencies=[Depends(require_auth)])
async def lab_profiles():
    return await asyncio.to_thread(list_scan_profiles)


async def _execute_lab_scan(profile: str, ip_in: str) -> Dict[str, Any]:
    """Run one Device Lab scan and persist it (history + merged known ports)."""
    res = await asyncio.to_thread(run_lab_scan, profile, ip_in)
    ip = res.get("ip") or ip_in
    if res.get("ok"):
        prev = storage.get_host_scan(ip) or {}
        if profile in _LAB_PORT_PROFILES or res.get("hostname"):
            merged: Dict[tuple, Dict[str, Any]] = {
                (int(p.get("port", 0)), p.get("proto", "tcp")): p for p in prev.get("ports", [])
            }
            if profile == "full_tcp":
                merged = {k: v for k, v in merged.items() if k[1] != "tcp"}
            for p in res.get("ports", []):
                merged[(int(p.get("port", 0)), p.get("proto", "tcp"))] = {
                    k: p.get(k, "") for k in ("port", "proto", "state", "service", "product", "version", "extrainfo")
                }
            ports = sorted(merged.values(), key=lambda x: (x.get("proto", ""), int(x.get("port", 0))))
            storage.save_host_scan(
                ip=ip,
                hostname=res.get("hostname", "") or "",
                vendor=res.get("vendor", "") or "",
                ports=ports,
                os_guess=res.get("os_guess") or prev.get("os_guess", ""),
                raw_summary=f"{res.get('profile_name', profile)}: {len(res.get('ports', []))} open",
            )
    storage.add_scan_run(ip, profile, bool(res.get("ok")), res)
    return res


@app.post("/api/network/lab/scan", dependencies=[Depends(require_auth)])
async def lab_scan(body: LabScanIn):
    if body.profile not in SCAN_PROFILES:
        raise HTTPException(status_code=400, detail="unknown scan profile")
    async with _LAB_SEM:
        return await _execute_lab_scan(body.profile, body.ip)


# ---------------- Auto-Lab: every scan on every live device ----------------

def _autolab_targets() -> List[Dict[str, Any]]:
    import ipaddress as _ipa

    ctx = collect_host_network_context()
    self_ips: set = set()
    docker_nets = []
    host_ip = ""
    for itf in ctx.get("interfaces", []):
        for c in itf.get("addresses", []):
            try:
                io = _ipa.ip_interface(c)
            except ValueError:
                continue
            self_ips.add(str(io.ip))
            if itf.get("is_docker_bridge"):
                docker_nets.append(io.network)
            elif not host_ip:
                host_ip = str(io.ip)
    out: List[Dict[str, Any]] = []
    seen: set = set()
    for d in storage.sync_lan_devices([]):
        ip = (d.get("ip") or "").strip()
        if not ip or ip in seen or ip in self_ips or (d.get("mac") or "").lower().startswith("02:42:"):
            continue
        try:
            addr = _ipa.ip_address(ip)
            if addr.version != 4 or any(addr in n for n in docker_nets):
                continue
        except ValueError:
            continue
        seen.add(ip)
        out.append(d)
    out.sort(key=lambda d: (0 if d.get("is_gateway") else 1, tuple(int(x) for x in d["ip"].split("."))))
    if host_ip:
        out.insert(0, {"ip": host_ip, "label": "THIS MACHINE (YOU)", "state": "REACHABLE"})
    return out


def _autolab_recent_ok(ip: str, max_age_s: float) -> set:
    cutoff = time.time() - max_age_s
    return {r["profile"] for r in storage.list_scan_runs(ip, 25) if r["ok"] and r["ts"] >= cutoff}


def _autolab_available(profile: str) -> tuple:
    info = next((p for p in list_scan_profiles()["profiles"] if p["id"] == profile), None)
    if not info:
        return (False, "unknown profile")
    return (bool(info["available"]), info.get("blocked_reason", ""))


autolab = AutoLab(_execute_lab_scan, _autolab_targets, _autolab_recent_ok, _autolab_available)


class AutoLabStartIn(BaseModel):
    profiles: Optional[List[str]] = None
    concurrency: int = Field(default=3, ge=1, le=6)
    rescan_hours: float = Field(default=24.0, ge=0, le=24 * 30)
    include_offline: bool = False


@app.post("/api/network/autolab/start", dependencies=[Depends(require_auth)])
async def autolab_start(body: AutoLabStartIn):
    return autolab.start(body.profiles, body.concurrency, body.rescan_hours, body.include_offline)


@app.post("/api/network/autolab/stop", dependencies=[Depends(require_auth)])
async def autolab_stop():
    return autolab.stop()


@app.get("/api/network/autolab/status", dependencies=[Depends(require_auth)])
async def autolab_status():
    return autolab.snapshot()


@app.get("/api/network/lab/history/{ip}", dependencies=[Depends(require_auth)])
async def lab_history(ip: str, limit: int = Query(default=15, ge=1, le=25)):
    return {"ip": ip, "runs": storage.list_scan_runs(ip, limit)}


@app.post("/api/network/lab/explain", dependencies=[Depends(require_auth)])
async def lab_explain(node: Dict[str, Any]):
    return explain_device(node)


@app.post("/api/network/device-meta", dependencies=[Depends(require_auth)])
async def update_lan_device_meta(body: LanDeviceMetaIn):
    updated = storage.set_lan_device_meta(
        body.ip,
        body.mac,
        trusted=body.trusted,
        label=body.label,
        device_type=body.device_type,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="LAN device not found")
    return {"ok": True, "device": updated}


# --- Phase 2: Website Sensor Ingestion & Threat Scoring ---

@app.post("/api/v1/sensor/ingest", dependencies=[Depends(require_auth)])
async def ingest_sensor_event(ev: SensorEventIn):
    client_ip = resolve_client_ip(ev.peer_ip, ev.x_forwarded_for, ev.x_real_ip)
    if ev.site_url:
        storage.upsert_site(ev.site, url=ev.site_url, inc_events=0)

    evaluation = detector.evaluate_http_event(
        ip=client_ip,
        site=ev.site,
        method=ev.method,
        path=ev.path,
        query=ev.query,
        status_code=ev.status_code,
        user_agent=ev.user_agent,
        body_sample=ev.body_sample,
        canary_triggered=ev.canary_triggered,
    )
    enforcement = await asyncio.to_thread(containment.auto_enforce_recommendation, evaluation)
    if enforcement and enforcement.get("actor", {}).get("status") in ("jailed", "banned"):
        st = enforcement["actor"]["status"]
        al = storage.record_security_alert(
            source="web",
            severity="high" if st == "jailed" else "critical",
            category=f"auto_{st}",
            subject=client_ip,
            details=f"Auto-enforced {st} on {client_ip} ({ev.site} {ev.method} {ev.path})",
            dedupe_seconds=300,
        )
        if al:
            _dispatch_webhook_alerts([al])
    return {
        "client_ip": client_ip,
        "evaluation": evaluation,
        "enforcement": enforcement,
    }


@app.get("/api/v1/sensor/decisions", dependencies=[Depends(require_auth)])
async def sensor_decisions():
    return {
        "decisions": storage.get_actor_decisions(),
        "allowlist_cidrs": settings.allowlist_cidrs,
    }


def _current_policy_dict() -> Dict[str, Any]:
    return {
        "firewall_armed": settings.firewall_armed,
        "auto_enforce": settings.auto_enforce,
        "tarpit_threshold": settings.tarpit_threshold,
        "jail_threshold": settings.jail_threshold,
        "ban_threshold": settings.ban_threshold,
        "allowlist_cidrs": settings.allowlist_cidrs,
        "trusted_proxy_cidrs": settings.trusted_proxy_cidrs,
        "abuseipdb_configured": bool(settings.abuseipdb_api_key),
        "bg_scan_enabled": settings.bg_scan_enabled,
        "bg_scan_interval": settings.bg_scan_interval,
        "alert_ignore_random_mac": settings.alert_ignore_random_mac,
        "webhook_url": settings.webhook_url,
        "router_lease_source": settings.router_lease_source,
    }


def _enrich_snapshot_explanations(
    proc_m: Dict[str, Any],
    docker_m: Dict[str, Any],
    sock_m: Dict[str, Any],
    alerts: List[Dict[str, Any]],
) -> None:
    for p in proc_m.get("anomalies", []) or []:
        p["explanation"] = explain_process_anomaly(p)
    for p in proc_m.get("processes", []) or []:
        if p.get("flags"):
            p["explanation"] = explain_process_anomaly(p)
    for c in docker_m.get("containers", []) or []:
        if c.get("security_flags"):
            c["explanation"] = explain_docker_container(c)
    for conn in sock_m.get("connections", []) or []:
        if conn.get("anomaly"):
            conn["explanation"] = explain_socket_anomaly(conn)
    for al in alerts:
        al["explanation"] = explain_alert(al)


def _build_threats_payload(
    *,
    actors_limit: int = 100,
    events_limit: int = 120,
    hp_limit: int = 80,
    alerts_limit: int = 80,
    include_enf: bool = False,
    alerts_override: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    events = storage.list_threat_events(limit=events_limit)
    for ev in events:
        ev["explanation"] = explain_threat_event(ev)

    hp_logs = storage.list_honeypot_logs(limit=hp_limit)
    for hp in hp_logs:
        hp["explanation"] = explain_honeypot_hit(hp)

    events_by_ip: Dict[str, List[Dict[str, Any]]] = {}
    for ev in events:
        ip = ev.get("ip")
        if ip:
            events_by_ip.setdefault(ip, []).append(ev)

    actors = storage.list_actors(actors_limit)
    for actor in actors:
        actor["explanation"] = explain_actor(actor, events_by_ip.get(actor.get("ip", "")))

    alerts = alerts_override if alerts_override is not None else storage.list_security_alerts(limit=alerts_limit)
    if alerts_override is None:
        for al in alerts:
            al["explanation"] = explain_alert(al)

    payload: Dict[str, Any] = {
        "actors": actors,
        "events": events,
        "honeypot_logs": hp_logs,
        "sites": storage.list_sites(),
        "alerts": alerts,
        "policy": _current_policy_dict(),
    }
    if include_enf:
        payload["enforcement_log"] = storage.list_enforcement_log(limit=80)
    return payload


@app.get("/api/threats/overview", dependencies=[Depends(require_auth)])
async def threats_overview():
    return _build_threats_payload(
        actors_limit=100,
        events_limit=120,
        hp_limit=80,
        alerts_limit=80,
        include_enf=True,
    )


@app.get("/api/threats/guide", dependencies=[Depends(require_auth)])
async def threat_guide():
    return {"guide": list_threat_guide()}


@app.get("/api/threats/explain/actor/{ip}", dependencies=[Depends(require_auth)])
async def explain_threat_actor(ip: str):
    actor = storage.get_actor(ip)
    if not actor:
        raise HTTPException(status_code=404, detail=f"Actor '{ip}' not found")
    recent = [ev for ev in storage.list_threat_events(limit=80) if ev.get("ip") == ip]
    return {"actor": actor, "explanation": explain_actor(actor, recent)}


@app.get("/api/threats/storyline/{ip}", dependencies=[Depends(require_auth)])
async def actor_storyline(ip: str):
    actor = storage.get_actor(ip)
    if not actor:
        raise HTTPException(status_code=404, detail=f"Actor '{ip}' not found")
    events = [ev for ev in storage.list_threat_events(limit=120) if ev.get("ip") == ip]
    hp_logs = [hp for hp in storage.list_honeypot_logs(limit=80) if hp.get("ip") == ip]
    enf_logs = [e for e in storage.list_enforcement_log(limit=80) if e.get("ip") == ip]
    return build_actor_storyline(actor, events=events, honeypot_logs=hp_logs, enforcement_log=enf_logs)


@app.get("/api/network/device-profile/{ip}", dependencies=[Depends(require_auth)])
async def network_device_profile(ip: str, probe: bool = True):
    devices = {d.get("ip"): d for d in storage.sync_lan_devices([])}
    dev = devices.get(ip, {"ip": ip})
    scan = storage.get_host_scan(ip) or {}
    mdns = (await asyncio.to_thread(collect_mdns_cache)).get(ip)
    ssdp_cache = get_cached_ssdp_devices()
    ssdp_raw = ssdp_cache.get(ip) or {}
    ssdp_info = {}
    if probe and ssdp_raw.get("location"):
        ssdp_info = await asyncio.to_thread(fetch_ssdp_device_info, ssdp_raw["location"])
    banners = {}
    if probe and scan.get("ports"):
        banners = await asyncio.to_thread(probe_service_banners, ip, scan["ports"])
    return build_device_profile(
        ip=ip,
        device_row=dev,
        scan_row=scan,
        mdns_info=mdns,
        ssdp_info=ssdp_info,
        banners=banners,
    )


@app.get("/api/tools/status", dependencies=[Depends(require_auth)])
async def tools_status():
    return {"tools": get_oss_tools_status()}


@app.get("/api/library", dependencies=[Depends(require_auth)])
async def radar_library():
    return await asyncio.to_thread(get_library_catalog)


@app.post("/api/network/discovery-sweep", dependencies=[Depends(require_auth)])
async def network_discovery_sweep():
    mdns, ssdp = await asyncio.gather(
        asyncio.to_thread(collect_mdns_cache, True),
        asyncio.to_thread(discover_ssdp_devices, 1.2, True),
    )
    return {"ok": True, "mdns_count": len(mdns), "ssdp_count": len(ssdp), "mdns": mdns, "ssdp": ssdp}


@app.post("/api/network/passive-capture", dependencies=[Depends(require_auth)])
async def network_passive_capture():
    return await asyncio.to_thread(run_passive_capture, 4, 40)


@app.post("/api/network/profile-all", dependencies=[Depends(require_auth)])
async def network_profile_all():
    devices = [d for d in storage.sync_lan_devices([]) if d.get("ip") and d.get("state") != "OFFLINE"][:12]
    scans = storage.list_host_scans()
    mdns = await asyncio.to_thread(collect_mdns_cache)
    ssdp_cache = get_cached_ssdp_devices()

    async def _one(dev: Dict[str, Any]) -> Dict[str, Any]:
        ip = dev["ip"]
        scan = scans.get(ip) or {}
        banners = await asyncio.to_thread(probe_service_banners, ip, scan.get("ports") or []) if scan.get("ports") else {}
        return build_device_profile(
            ip=ip,
            device_row=dev,
            scan_row=scan,
            mdns_info=mdns.get(ip),
            ssdp_info=ssdp_cache.get(ip) or {},
            banners=banners,
        )

    profiles = await asyncio.gather(*(_one(d) for d in devices))
    return {"ok": True, "count": len(profiles), "profiles": profiles}


@app.post("/api/tools/trivy", dependencies=[Depends(require_auth)])
async def trivy_scan(body: TrivyScanIn):
    return await asyncio.to_thread(run_trivy_scan, body.image)


@app.post("/api/tools/ingest-eve", dependencies=[Depends(require_auth)])
async def ingest_eve_lines(body: EveIngestIn):
    ingested = 0
    alerts_created = 0
    fingerprints: List[Dict[str, Any]] = []
    for line in body.lines:
        parsed = parse_suricata_eve_line(line)
        if not parsed:
            continue
        ingested += 1
        if parsed["kind"] == "alert":
            created = storage.record_security_alert(
                source="suricata",
                severity=parsed["severity"],
                category="suricata_ids_alert",
                subject=f"{parsed['src_ip']} -> {parsed['dest_ip']}",
                details=f"{parsed['signature']} ({parsed['signature_category']})",
            )
            if created:
                alerts_created += 1
        else:
            fingerprints.append(parsed)
    return {"ok": True, "ingested": ingested, "alerts_created": alerts_created, "fingerprints": fingerprints[:50]}


@app.get("/api/alerts", dependencies=[Depends(require_auth)])
async def list_alerts(limit: int = Query(default=100, ge=10, le=300), unacked_only: bool = False):
    alerts = storage.list_security_alerts(limit=limit, unacked_only=unacked_only)
    for al in alerts:
        al["explanation"] = explain_alert(al)
    unacked = sum(1 for a in alerts if not a.get("acked")) if not unacked_only else len(alerts)
    return {"alerts": alerts, "unacked_count": unacked}


@app.post("/api/alerts/ack", dependencies=[Depends(require_auth)])
async def ack_alerts(body: AlertAckIn):
    count = storage.ack_security_alert(body.id)
    return {"ok": True, "acked": count}


@app.post("/api/alerts/test-webhook", dependencies=[Depends(require_auth)])
async def test_webhook(body: WebhookTestIn):
    target_url = (body.url if body.url is not None else settings.webhook_url).strip()
    sample = {
        "source": "radar",
        "severity": "info",
        "category": "webhook_test",
        "subject": "RADAR Watchtower",
        "details": "Test alert from RADAR Security & System Control Plane.",
    }
    return await send_webhook_alert(target_url, sample)


# --- Phase 3: Containment, Honeypot Jail, Tarpit, Settings & Reporting ---

@app.post("/api/threats/action", dependencies=[Depends(require_auth)])
async def actor_action(body: ActionIn):
    res = await asyncio.to_thread(
        containment.apply_action,
        ip=body.ip,
        action=body.action,
        reason=body.reason,
        ttl_seconds=body.ttl_seconds,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "action failed"))
    st = res.get("actor", {}).get("status")
    if st in ("jailed", "banned"):
        al = storage.record_security_alert(
            source="containment",
            severity="high" if st == "jailed" else "critical",
            category=f"manual_{st}",
            subject=body.ip,
            details=f"Operator applied {st} to {body.ip} ({body.reason})",
            dedupe_seconds=60,
        )
        if al:
            _dispatch_webhook_alerts([al])
    return res


@app.post("/api/threats/policy", dependencies=[Depends(require_auth)])
async def update_policy(body: SettingsPatchIn):
    persisted: Dict[str, Any] = {}
    if body.firewall_armed is not None:
        settings.firewall_armed = body.firewall_armed
        persisted["firewall_armed"] = settings.firewall_armed
    if body.auto_enforce is not None:
        settings.auto_enforce = body.auto_enforce
        persisted["auto_enforce"] = settings.auto_enforce
    if body.allowlist_cidr_add:
        cidr = body.allowlist_cidr_add.strip()
        if cidr and cidr not in settings.allowlist_cidrs:
            settings.allowlist_cidrs.append(cidr)
            persisted["allowlist_cidrs"] = settings.allowlist_cidrs
    if body.bg_scan_enabled is not None:
        settings.bg_scan_enabled = body.bg_scan_enabled
        persisted["bg_scan_enabled"] = settings.bg_scan_enabled
    if body.bg_scan_interval is not None:
        settings.bg_scan_interval = max(10, min(3600, int(body.bg_scan_interval)))
        persisted["bg_scan_interval"] = settings.bg_scan_interval
    if body.alert_ignore_random_mac is not None:
        settings.alert_ignore_random_mac = body.alert_ignore_random_mac
        persisted["alert_ignore_random_mac"] = settings.alert_ignore_random_mac
    if body.webhook_url is not None:
        settings.webhook_url = body.webhook_url.strip()
        persisted["webhook_url"] = settings.webhook_url
    if body.router_lease_source is not None:
        settings.router_lease_source = body.router_lease_source.strip()
        persisted["router_lease_source"] = settings.router_lease_source
    if persisted:
        storage.set_persisted_settings(persisted)
    return {"ok": True, **_current_policy_dict()}


@app.post("/api/threats/enrich/{ip}", dependencies=[Depends(require_auth)])
async def enrich_actor_ip(ip: str):
    return await enrich_ip(ip, storage)


@app.get("/api/threats/report/{ip}", dependencies=[Depends(require_auth)])
async def get_abuse_report(ip: str):
    return build_abuse_report(ip, storage)


@app.post("/api/threats/report/{ip}/submit", dependencies=[Depends(require_auth)])
async def submit_abuse_report(ip: str, body: AbuseReportSubmitIn):
    packet = build_abuse_report(ip, storage)
    comment = body.comment or packet["report_text"]
    return await submit_to_abuseipdb(ip, comment, body.categories)


# ---------------- Home Sentry (probes against THIS machine) ----------------

SIMULATION_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
SIMULATION_SITES = ["demo-shop.local"]


def _is_simulated_ip(ip: str) -> bool:
    try:
        return any(ipaddress.ip_address(ip) in n for n in SIMULATION_NETS)
    except ValueError:
        return False


def _desktop_notify(title: str, body: str, urgency: str = "normal") -> None:
    import shutil as _sh
    import subprocess as _sp

    ns = _sh.which("notify-send")
    if not ns or (
        not os.environ.get("DBUS_SESSION_BUS_ADDRESS")
        and not os.environ.get("DISPLAY")
        and not os.environ.get("WAYLAND_DISPLAY")
    ):
        return
    try:
        _sp.Popen([ns, "-a", "RADAR", "-u", urgency, title, body], stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
    except Exception:
        pass


async def _on_sentry_detection(det: Dict[str, Any]) -> None:
    ip = det["ip"]
    allowlisted = settings.is_allowlisted(ip) or ((storage.get_actor(ip) or {}).get("status") == "allowlisted")
    delta = 0 if allowlisted else int(det.get("score_delta", 0))
    site = "this-host (simulated)" if det.get("simulated") else "this-host"
    actor = storage.record_threat_event(
        ip=ip,
        site=site,
        method="TCP",
        path=f":{det.get('port')} {det.get('service') or ''}".strip(),
        status_code=0,
        user_agent="",
        category=det["category"],
        severity=det["severity"],
        score_delta=delta,
        details=det.get("details", ""),
        raw_sample=det.get("raw_sample", ""),
        window_seconds=settings.score_window_seconds,
    )
    enforcement = None
    if not allowlisted and det["category"] != "inbound_connection":
        rec = detector._recommend_action(ip, actor)
        enforcement = await asyncio.to_thread(
            containment.auto_enforce_recommendation,
            {"flagged": True, "ip": ip, "recommended_action": rec, "actor": actor},
        )
    sev = det["severity"] if not allowlisted else "info"
    al = storage.record_security_alert(
        source="sentry",
        severity=sev,
        category=det["category"],
        subject=ip,
        details=det.get("details", "") + (" [allowlisted — not scored]" if allowlisted else ""),
        dedupe_seconds=60 if det["category"] != "inbound_connection" else 1800,
    )
    if al:
        _dispatch_webhook_alerts([al])
        if sev in ("high", "medium", "critical"):
            act = (enforcement or {}).get("actor", {}).get("status") or actor.get("status", "monitored")
            mode = "" if settings.firewall_armed else " (firewall in dry-run: logged, not blocked)"
            _desktop_notify(
                f"RADAR: {det['category'].replace('_', ' ')} from {ip}",
                f"{det.get('details', '')}\nStatus: {act}{mode}",
                "critical" if sev == "high" else "normal",
            )


sentry = HostSentry(_on_sentry_detection)


def _firewall_capability() -> Dict[str, Any]:
    import shutil as _sh
    import subprocess as _sp

    nft = _sh.which("nft") or "/usr/sbin/nft"
    can = os.geteuid() == 0
    if not can:
        try:
            r = _sp.run(["sudo", "-n", "-l", nft], capture_output=True, text=True, timeout=3, check=False)
            can = r.returncode == 0
        except Exception:
            can = False
    return {"nft_path": nft, "can_enforce": can}


@app.get("/api/sentry/status", dependencies=[Depends(require_auth)])
async def sentry_status():
    fw = await asyncio.to_thread(_firewall_capability)
    st = sentry.status()
    st.update(
        {
            "firewall_armed": settings.firewall_armed,
            "auto_enforce": settings.auto_enforce,
            "firewall_can_enforce": fw["can_enforce"],
            "nft_path": fw["nft_path"],
            "webhook_configured": bool(settings.webhook_url),
            "desktop_notify": bool(os.environ.get("DBUS_SESSION_BUS_ADDRESS") or os.environ.get("DISPLAY")),
            "bg_scan_enabled": settings.bg_scan_enabled,
            "thresholds": {"tarpit": settings.tarpit_threshold, "jail": settings.jail_threshold, "ban": settings.ban_threshold},
        }
    )
    return st


@app.post("/api/sentry/test", dependencies=[Depends(require_auth)])
async def sentry_self_test():
    """Push a fake port scan (from a TEST-NET documentation IP) through the real detection pipeline."""
    test_ip = "198.51.100.77"
    ports = [p for p in (3389, 5900, 2222) if p in DECOY_PORTS]
    for p in ports:
        await sentry.record_decoy_hit(test_ip, p, DECOY_PORTS[p][0], b"", simulated=True)
    return {"ok": True, "simulated_ip": test_ip, "ports": ports, "actor": storage.get_actor(test_ip)}


class ThreatClearIn(BaseModel):
    scope: str = Field(default="simulated", pattern="^(simulated|all)$")
    include_alerts: bool = True


@app.post("/api/threats/clear", dependencies=[Depends(require_auth)])
async def clear_threat_feed(body: ThreatClearIn):
    actors = storage.list_actors(500)
    if body.scope == "simulated":
        ips = sorted({a["ip"] for a in actors if _is_simulated_ip(a["ip"])} | {"203.0.113.42", "198.51.100.77"})
        targets = [a for a in actors if a["ip"] in ips]
        sites = SIMULATION_SITES + ["this-host (simulated)"]
    else:
        ips, sites, targets = None, None, actors
    # Lift real firewall bans before forgetting them so nothing stays blocked invisibly.
    for a in targets:
        if a.get("status") == "banned" and settings.firewall_armed:
            await asyncio.to_thread(
                containment.apply_action, ip=a["ip"], action="monitor", reason="feed_cleared", ttl_seconds=0
            )
    counts = storage.clear_threat_data(ips=ips, sites=sites, include_alerts=body.include_alerts)
    sentry.clear_recent(simulated_only=(body.scope == "simulated"))
    return {"ok": True, "scope": body.scope, "deleted": counts}


@app.post("/api/threats/simulate", dependencies=[Depends(require_auth)])
async def simulate_attack():
    """Generate a safe simulated probe sequence (using TEST-NET-3 documentation IP 203.0.113.42) to verify rules."""
    test_ip = "203.0.113.42"
    scenarios = [
        ("GET", "/.env", "sqlmap/1.7.2", 404, False),
        ("GET", "/wp-login.php", "nikto/2.1.6", 404, False),
        ("GET", "/search?q=' UNION SELECT username,password FROM users--", "Mozilla/5.0", 400, False),
        ("GET", "/internal-admin-backup", "nuclei", 200, True),
    ]
    method, path, ua, status, canary = random.choice(scenarios)
    ev = detector.evaluate_http_event(
        ip=test_ip,
        site="demo-shop.local",
        method=method,
        path=path,
        status_code=status,
        user_agent=ua,
        canary_triggered=canary,
    )
    enf = await asyncio.to_thread(containment.auto_enforce_recommendation, ev)
    if (ev.get("recommended_action") == "jailed") or (enf and enf.get("actor", {}).get("status") == "jailed"):
        storage.record_honeypot_hit(
            ip=test_ip,
            site="demo-shop.local",
            method="POST",
            path="/admin/login",
            query="",
            headers={"user-agent": ua, "host": "demo-shop.local"},
            body_sample="username=admin&password=SuperSecretGuess123!",
            lure_hit="fake_admin_login_submit",
            session_id="sim-2030113",
        )
    return {"simulated_ip": test_ip, "evaluation": ev, "enforcement": enf}


# --- Deception Honeypot Jail & Tarpit Routes ---

@app.api_route("/jail/{subpath:path}", methods=["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"])
async def jail_catchall(request: Request, subpath: str):
    peer = request.client.host if request.client else "127.0.0.1"
    client_ip = resolve_client_ip(
        peer,
        request.headers.get("x-forwarded-for"),
        request.headers.get("x-real-ip"),
    )
    site = request.headers.get("x-radar-site", "local-jail")
    return await handle_honeypot_request(
        request,
        storage,
        client_ip=client_ip,
        subpath="/" + subpath,
        site=site,
    )


@app.get("/tarpit/{subpath:path}")
async def tarpit_catchall(subpath: str):
    return await handle_tarpit_response("/" + subpath, chunks=6, delay_seconds=0.6)


# --- Host Guard (SSH/sudo, FIM, Baseline Drift) ---

class FimBaselineIn(BaseModel):
    paths: Optional[List[str]] = None


class TlsCheckIn(BaseModel):
    targets: List[str] = Field(default_factory=list)
    save: bool = False


class YaraRuleIn(BaseModel):
    name: str
    source: str


class YaraTestIn(BaseModel):
    sample_text: str
    source: Optional[str] = None


class SpokeIngestIn(BaseModel):
    node_id: str
    hostname: str = ""
    os: str = ""
    cpu_pct: float = 0.0
    mem_pct: float = 0.0
    disk_pct: float = 0.0
    load_1m: float = 0.0
    listening_ports: int = 0
    uptime_s: int = 0


@app.get("/api/host/auth-logs", dependencies=[Depends(require_auth)])
async def host_auth_logs(limit: int = Query(default=200, ge=20, le=1000), ingest: bool = False):
    res = await asyncio.to_thread(scan_auth_logs, limit)
    if ingest:
        for entry in res.get("failed_ssh_ips", []):
            ip = entry.get("ip")
            cnt = int(entry.get("count") or 0)
            if ip and cnt >= 5 and not settings.is_allowlisted(ip):
                storage.record_threat_event(
                    ip=ip,
                    site="ssh-auth",
                    method="SSH",
                    path="/ssh-auth",
                    status_code=401,
                    user_agent=",".join(entry.get("users", [])[:4]),
                    category="ssh_bruteforce",
                    severity="high" if cnt >= 10 else "medium",
                    score_delta=min(60, cnt * 5),
                    details=f"{cnt} failed SSH auth attempts (users: {', '.join(entry.get('users', [])[:4])})",
                    raw_sample=entry.get("sample", ""),
                )
    return res


@app.get("/api/host/fim", dependencies=[Depends(require_auth)])
async def host_fim_status():
    persisted = storage.get_persisted_settings()
    baseline = persisted.get("fim_baseline")
    paths = persisted.get("fim_paths") or DEFAULT_FIM_PATHS
    current = await asyncio.to_thread(compute_fim_hashes, paths)
    if not isinstance(baseline, dict):
        return {"has_baseline": False, "paths": paths, "current": current, "diff": None}
    diff = diff_fim_hashes(baseline, current)
    if diff.get("has_changes"):
        for mod in diff.get("modified", []):
            storage.record_security_alert(
                source="host",
                severity="high",
                category="fim_modified",
                subject=mod.get("path", "file"),
                details=f"Watched file modified: {mod.get('path')}",
                dedupe_seconds=1800,
            )
    return {"has_baseline": True, "paths": paths, "current": current, "diff": diff}


@app.post("/api/host/fim/baseline", dependencies=[Depends(require_auth)])
async def host_fim_save_baseline(body: FimBaselineIn):
    paths = [p.strip() for p in (body.paths or DEFAULT_FIM_PATHS) if p.strip()]
    hashes = await asyncio.to_thread(compute_fim_hashes, paths)
    storage.set_persisted_settings({"fim_paths": paths, "fim_baseline": hashes})
    return {"ok": True, "paths": paths, "count": len(hashes)}


@app.get("/api/host/drift", dependencies=[Depends(require_auth)])
async def host_drift_status():
    persisted = storage.get_persisted_settings()
    baseline = persisted.get("host_baseline")
    docker_m = await asyncio.to_thread(collect_docker_overview)
    current = await asyncio.to_thread(collect_host_baseline, docker_m.get("containers", []))
    if not isinstance(baseline, dict):
        return {"has_baseline": False, "current": current, "diff": None}
    diff = diff_baselines(baseline, current)
    if diff.get("has_drift"):
        if diff.get("added_ports"):
            storage.record_security_alert(
                source="host",
                severity="medium",
                category="host_port_drift",
                subject="listening_ports",
                details=f"New listening ports since baseline: {', '.join(diff['added_ports'][:6])}",
                dedupe_seconds=1800,
            )
        if diff.get("changed_authorized_keys"):
            storage.record_security_alert(
                source="host",
                severity="critical",
                category="ssh_authorized_keys_change",
                subject="authorized_keys",
                details=f"SSH authorized_keys modified: {', '.join(diff['changed_authorized_keys'])}",
                dedupe_seconds=1800,
            )
    return {"has_baseline": True, "current": current, "diff": diff}


@app.post("/api/host/drift/baseline", dependencies=[Depends(require_auth)])
async def host_drift_save_baseline():
    docker_m = await asyncio.to_thread(collect_docker_overview)
    baseline = await asyncio.to_thread(collect_host_baseline, docker_m.get("containers", []))
    storage.set_persisted_settings({"host_baseline": baseline})
    return {"ok": True, "baseline": baseline}


# --- Network Intelligence (DNS & TLS) ---

@app.get("/api/network/dns", dependencies=[Depends(require_auth)])
async def network_dns_activity(log_path: Optional[str] = None, limit: int = Query(default=500, ge=50, le=2000)):
    return await asyncio.to_thread(collect_dns_activity, log_path, limit)


@app.get("/api/network/tls-check", dependencies=[Depends(require_auth)])
async def network_tls_get():
    persisted = storage.get_persisted_settings()
    targets = persisted.get("tls_targets") or []
    results = await asyncio.to_thread(check_tls_targets, targets) if targets else []
    return {"targets": targets, "results": results}


@app.post("/api/network/tls-check", dependencies=[Depends(require_auth)])
async def network_tls_post(body: TlsCheckIn):
    targets = [t.strip() for t in body.targets if t.strip()][:25]
    if body.save:
        storage.set_persisted_settings({"tls_targets": targets})
    results = await asyncio.to_thread(check_tls_targets, targets)
    for r in results:
        if r.get("status") in ("expired", "critical"):
            storage.record_security_alert(
                source="tls",
                severity="high" if r.get("status") == "expired" else "medium",
                category="tls_cert_expiry",
                subject=f"{r.get('host')}:{r.get('port')}",
                details=f"TLS certificate {r.get('status')} (days_remaining={r.get('days_remaining')})",
                dedupe_seconds=3600,
            )
    return {"targets": targets, "results": results}


# --- YARA Rules & Incident Bundle Export ---

@app.get("/api/yara/rules", dependencies=[Depends(require_auth)])
async def yara_list():
    return await asyncio.to_thread(list_yara_rules)


@app.post("/api/yara/rules", dependencies=[Depends(require_auth)])
async def yara_save(body: YaraRuleIn):
    res = await asyncio.to_thread(save_yara_rule, body.name, body.source)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Invalid YARA rule"))
    return res


@app.delete("/api/yara/rules/{name}", dependencies=[Depends(require_auth)])
async def yara_delete(name: str):
    res = await asyncio.to_thread(delete_yara_rule, name)
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res.get("error", "Not found"))
    return res


@app.post("/api/yara/test", dependencies=[Depends(require_auth)])
async def yara_test(body: YaraTestIn):
    return await asyncio.to_thread(test_yara_rule, body.sample_text, body.source)


@app.get("/api/threats/export/{ip}", dependencies=[Depends(require_auth)])
async def export_incident_bundle(ip: str):
    actor = storage.get_actor(ip)
    events = storage.list_threat_events(ip=ip, limit=250)
    hp_logs = storage.list_honeypot_logs(ip=ip, limit=150)
    actor_obj = actor or {"ip": ip, "score": 0, "status": "unknown", "tags": [], "intel": {}}
    story = build_actor_storyline(actor_obj, events, hp_logs)
    explanation = explain_actor(actor_obj, events)
    report = build_abuse_report(ip, storage)
    explanation["storyline"] = story
    zip_bytes = await asyncio.to_thread(
        build_incident_bundle_zip, ip, actor, events, hp_logs, report, explanation
    )
    safe_ip = ip.replace(":", "_").replace("/", "_")
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="radar_incident_{safe_ip}.zip"'},
    )


# --- Digest & Multi-Host Spoke Hub ---

@app.get("/api/alerts/digest", dependencies=[Depends(require_auth)])
async def get_security_digest(hours: int = Query(default=24, ge=1, le=168)):
    return await asyncio.to_thread(build_security_digest, storage, hours)


@app.post("/api/alerts/digest/send", dependencies=[Depends(require_auth)])
async def send_security_digest(hours: int = Query(default=24, ge=1, le=168)):
    digest = await asyncio.to_thread(build_security_digest, storage, hours)
    if not settings.webhook_url:
        return {"ok": False, "error": "No webhook URL configured", "digest": digest}
    res = await send_webhook_alert(
        settings.webhook_url,
        {
            "source": "digest",
            "severity": "info",
            "category": f"{hours}h_security_digest",
            "subject": "RADAR Digest",
            "details": digest["summary_text"],
        },
    )
    return {"ok": bool(res.get("ok")), "webhook": res, "digest": digest}


@app.post("/api/v1/spoke/ingest", dependencies=[Depends(require_auth)])
async def spoke_ingest(request: Request, body: SpokeIngestIn):
    peer = request.client.host if request.client else ""
    node = storage.upsert_spoke_node(body.model_dump(), remote_ip=peer)
    return {"ok": True, "node": node}


@app.get("/api/v1/spoke/nodes", dependencies=[Depends(require_auth)])
async def spoke_nodes():
    return {"nodes": storage.list_spoke_nodes()}


# --- Live WebSocket Stream ---

@app.websocket("/ws/live")
async def websocket_live(ws: WebSocket):
    token = ws.query_params.get("token") or ws.cookies.get("radar_token", "")
    if not token or not hmac.compare_digest(token.strip(), settings.api_token):
        await ws.close(code=4401)
        return

    await ws.accept()
    try:
        while True:
            payload = await _collect_snapshot_payload(60)
            payload["threats"] = {
                **_build_threats_payload(
                    actors_limit=60,
                    events_limit=60,
                    hp_limit=40,
                    alerts_limit=60,
                    include_enf=False,
                    alerts_override=payload.get("alerts", []),
                ),
                "firewall_armed": settings.firewall_armed,
                "auto_enforce": settings.auto_enforce,
            }
            await ws.send_json(payload)
            await asyncio.sleep(2.5)
    except WebSocketDisconnect:
        return
    except Exception:
        try:
            await ws.close()
        except Exception:
            pass
