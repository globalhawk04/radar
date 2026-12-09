"""System, CPU, RAM, GPU, disk, and process/thread anomaly collectors."""

from __future__ import annotations

from collections import deque
import os
import shutil
import subprocess
import threading
import time
from typing import Any, Deque, Dict, List, Optional

import psutil


WEB_DB_PARENTS = {
    "nginx",
    "apache2",
    "httpd",
    "caddy",
    "node",
    "gunicorn",
    "uvicorn",
    "php-fpm",
    "mysqld",
    "postgres",
    "mariadbd",
    "redis-server",
}

SHELL_OR_FETCH_CHILDREN = {
    "sh",
    "bash",
    "dash",
    "zsh",
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
}

SUSPICIOUS_TMP_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/")

_PREV_NET_LOCK = threading.Lock()
_PREV_NET = {"ts": 0.0, "bytes_sent": 0, "bytes_recv": 0}
_HISTORY_LOCK = threading.Lock()
_TELEMETRY_HISTORY: Deque[Dict[str, Any]] = deque(maxlen=240)


def record_telemetry_point(sys_metrics: Dict[str, Any], gpu_metrics: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Append a lightweight telemetry sample to the in-memory ring buffer and return recent history."""
    cpu_pct = float((sys_metrics.get("cpu") or {}).get("total_percent") or 0.0)
    ram_pct = float((sys_metrics.get("memory") or {}).get("percent") or 0.0)
    net_io = sys_metrics.get("network_io") or {}
    rx_bps = float(net_io.get("rx_bps") or 0.0)
    tx_bps = float(net_io.get("tx_bps") or 0.0)
    gpu_pct: Optional[float] = None
    if gpu_metrics and gpu_metrics.get("available") and gpu_metrics.get("gpus"):
        gpu_pct = float(gpu_metrics["gpus"][0].get("util_gpu") or 0.0)
    point = {
        "ts": round(time.time(), 1),
        "cpu": cpu_pct,
        "ram": ram_pct,
        "rx_bps": rx_bps,
        "tx_bps": tx_bps,
        "gpu": gpu_pct,
    }
    with _HISTORY_LOCK:
        _TELEMETRY_HISTORY.append(point)
        return list(_TELEMETRY_HISTORY)


def get_telemetry_history() -> List[Dict[str, Any]]:
    """Return buffered telemetry samples without recording a new point."""
    with _HISTORY_LOCK:
        return list(_TELEMETRY_HISTORY)


def collect_system_metrics() -> Dict[str, Any]:
    """Collect CPU, memory, swap, disk, network throughput, and temperature metrics."""
    cpu_per_core = psutil.cpu_percent(interval=None, percpu=True)
    cpu_total = round(sum(cpu_per_core) / max(len(cpu_per_core), 1), 1)
    load1, load5, load15 = os.getloadavg()

    vm = psutil.virtual_memory()
    sw = psutil.swap_memory()

    disks: List[Dict[str, Any]] = []
    for part in psutil.disk_partitions(all=False):
        if part.fstype in ("squashfs", "tmpfs", "devtmpfs", "overlay"):
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
            disks.append(
                {
                    "device": part.device,
                    "mountpoint": part.mountpoint,
                    "fstype": part.fstype,
                    "total_gb": round(usage.total / (1024**3), 2),
                    "used_gb": round(usage.used / (1024**3), 2),
                    "percent": usage.percent,
                }
            )
        except OSError:
            continue

    net = psutil.net_io_counters()
    now = time.time()
    tx_rate = 0.0
    rx_rate = 0.0
    with _PREV_NET_LOCK:
        if _PREV_NET["ts"] > 0 and now > _PREV_NET["ts"]:
            dt = now - _PREV_NET["ts"]
            tx_rate = round((net.bytes_sent - _PREV_NET["bytes_sent"]) / dt, 1)
            rx_rate = round((net.bytes_recv - _PREV_NET["bytes_recv"]) / dt, 1)
        _PREV_NET["ts"] = now
        _PREV_NET["bytes_sent"] = net.bytes_sent
        _PREV_NET["bytes_recv"] = net.bytes_recv

    temps: List[Dict[str, Any]] = []
    try:
        sensor_temps = psutil.sensors_temperatures() or {}
        for chip, entries in sensor_temps.items():
            for entry in entries[:3]:
                if entry.current is not None:
                    temps.append(
                        {
                            "chip": chip,
                            "label": entry.label or chip,
                            "current_c": round(entry.current, 1),
                        }
                    )
    except Exception:
        pass

    return {
        "hostname": os.uname().nodename,
        "uptime_seconds": int(time.time() - psutil.boot_time()),
        "cpu": {
            "total_percent": cpu_total,
            "per_core": cpu_per_core,
            "core_count": psutil.cpu_count(logical=True) or len(cpu_per_core),
            "load_avg": [round(load1, 2), round(load5, 2), round(load15, 2)],
        },
        "memory": {
            "total_gb": round(vm.total / (1024**3), 2),
            "used_gb": round(vm.used / (1024**3), 2),
            "available_gb": round(vm.available / (1024**3), 2),
            "percent": vm.percent,
        },
        "swap": {
            "total_gb": round(sw.total / (1024**3), 2),
            "used_gb": round(sw.used / (1024**3), 2),
            "percent": sw.percent,
        },
        "disks": disks[:8],
        "network_io": {
            "bytes_sent": net.bytes_sent,
            "bytes_recv": net.bytes_recv,
            "tx_bps": max(0.0, tx_rate),
            "rx_bps": max(0.0, rx_rate),
        },
        "temperatures": temps[:8],
    }


def collect_gpu_metrics() -> Dict[str, Any]:
    """Query NVIDIA GPU stats and compute apps via nvidia-smi if available."""
    nvsmi = shutil.which("nvidia-smi")
    if not nvsmi:
        return {"available": False, "gpus": [], "processes": []}

    gpus: List[Dict[str, Any]] = []
    procs: List[Dict[str, Any]] = []
    try:
        res = subprocess.run(
            [
                nvsmi,
                "--query-gpu=index,name,utilization.gpu,utilization.memory,memory.used,memory.total,temperature.gpu,power.draw",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if res.returncode == 0:
            for line in res.stdout.strip().splitlines():
                parts = [p.strip() for p in line.split(",")]
                if len(parts) >= 8:
                    gpus.append(
                        {
                            "index": int(parts[0]),
                            "name": parts[1],
                            "util_gpu": _safe_float(parts[2]),
                            "util_mem": _safe_float(parts[3]),
                            "mem_used_mb": _safe_float(parts[4]),
                            "mem_total_mb": _safe_float(parts[5]),
                            "temp_c": _safe_float(parts[6]),
                            "power_w": _safe_float(parts[7]),
                        }
                    )

        proc_res = subprocess.run(
            [
                nvsmi,
                "--query-compute-apps=pid,process_name,used_memory",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if proc_res.returncode == 0:
            for line in proc_res.stdout.strip().splitlines():
                if not line.strip():
                    continue
                parts = [p.strip() for p in line.split(",")]
                if len(parts) >= 3:
                    procs.append(
                        {
                            "pid": int(parts[0]),
                            "name": parts[1],
                            "used_mem_mb": _safe_float(parts[2]),
                        }
                    )
    except Exception as exc:
        return {"available": False, "error": str(exc), "gpus": [], "processes": []}

    return {"available": bool(gpus), "gpus": gpus, "processes": procs}


def evaluate_process_anomalies(
    *,
    name: str,
    parent_name: str,
    exe: str,
    cmdline: str,
) -> List[str]:
    """Flag security-relevant process anomalies without false-alarming normal desktop use."""
    flags: List[str] = []
    lname = (name or "").lower()
    lparent = (parent_name or "").lower()

    if exe and "(deleted)" in exe:
        flags.append("deleted_binary")
    if exe and exe.startswith(SUSPICIOUS_TMP_PREFIXES):
        flags.append("tmp_execution")
    elif cmdline:
        first_arg = cmdline.split(" ", 1)[0]
        if first_arg.startswith(SUSPICIOUS_TMP_PREFIXES):
            flags.append("tmp_execution")

    if lparent in WEB_DB_PARENTS and lname in SHELL_OR_FETCH_CHILDREN:
        flags.append("suspicious_spawn")

    return flags


def collect_processes(limit: int = 80) -> Dict[str, Any]:
    """Collect active processes, thread counts, and security anomaly flags."""
    proc_map: Dict[int, Dict[str, Any]] = {}
    total_threads = 0

    for p in psutil.process_iter(
        ["pid", "ppid", "name", "username", "cpu_percent", "memory_info", "num_threads", "status", "exe", "cmdline"]
    ):
        try:
            info = p.info
            pid = int(info["pid"])
            num_threads = int(info.get("num_threads") or 0)
            total_threads += num_threads
            mem_info = info.get("memory_info")
            rss_mb = round((mem_info.rss if mem_info else 0) / (1024**2), 1)
            cmd_list = info.get("cmdline") or []
            cmdline = " ".join(cmd_list)[:220] if cmd_list else (info.get("name") or "")
            proc_map[pid] = {
                "pid": pid,
                "ppid": int(info.get("ppid") or 0),
                "name": info.get("name") or "",
                "user": info.get("username") or "",
                "cpu_percent": round(float(info.get("cpu_percent") or 0.0), 1),
                "rss_mb": rss_mb,
                "threads": num_threads,
                "status": info.get("status") or "",
                "exe": info.get("exe") or "",
                "cmdline": cmdline,
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    anomalies: List[Dict[str, Any]] = []
    for pid, item in proc_map.items():
        parent = proc_map.get(item["ppid"])
        parent_name = parent["name"] if parent else ""
        flags = evaluate_process_anomalies(
            name=item["name"],
            parent_name=parent_name,
            exe=item["exe"],
            cmdline=item["cmdline"],
        )
        item["parent_name"] = parent_name
        item["flags"] = flags
        if flags:
            anomalies.append(item)

    sorted_procs = sorted(
        proc_map.values(),
        key=lambda x: (1 if x["flags"] else 0, x["cpu_percent"], x["rss_mb"]),
        reverse=True,
    )

    return {
        "total_processes": len(proc_map),
        "total_threads": total_threads,
        "anomalies": anomalies[:30],
        "processes": sorted_procs[:limit],
    }


def _safe_float(val: str) -> float:
    try:
        return round(float(val), 1)
    except (TypeError, ValueError):
        return 0.0
