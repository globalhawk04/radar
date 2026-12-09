#!/usr/bin/env python3
"""Lightweight RADAR Spoke Agent: ships host telemetry to a central RADAR Hub."""

from __future__ import annotations

import argparse
import platform
import socket
import time
from typing import Any, Dict

import httpx
import psutil


def collect_spoke_metrics(node_id: str) -> Dict[str, Any]:
    """Collect lightweight CPU, memory, disk, and listening-port metrics."""
    vm = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    load_avg = list(psutil.getloadavg()) if hasattr(psutil, "getloadavg") else [0.0, 0.0, 0.0]
    listen_ports = 0
    try:
        listen_ports = sum(1 for c in psutil.net_connections(kind="inet") if c.status == "LISTEN")
    except Exception:
        pass

    return {
        "node_id": node_id,
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "cpu_pct": round(psutil.cpu_percent(interval=0.2), 1),
        "mem_pct": round(vm.percent, 1),
        "disk_pct": round(disk.percent, 1),
        "load_1m": round(load_avg[0], 2),
        "listening_ports": listen_ports,
        "uptime_s": int(time.time() - psutil.boot_time()),
    }


def run_spoke(hub_url: str, token: str, node_id: str, interval: int) -> None:
    url = hub_url.rstrip("/") + "/api/v1/spoke/ingest"
    headers = {"X-Radar-Token": token}
    with httpx.Client(timeout=4.0) as client:
        while True:
            payload = collect_spoke_metrics(node_id)
            try:
                client.post(url, headers=headers, json=payload)
            except Exception:
                pass
            time.sleep(max(5, interval))


def main() -> None:
    parser = argparse.ArgumentParser(description="RADAR lightweight spoke telemetry agent")
    parser.add_argument("--hub-url", default="http://127.0.0.1:8765", help="Central RADAR Hub URL")
    parser.add_argument("--token", required=True, help="RADAR Hub API token")
    parser.add_argument("--node-id", default=socket.gethostname(), help="Unique node identifier")
    parser.add_argument("--interval", type=int, default=30, help="Report interval in seconds")
    args = parser.parse_args()
    run_spoke(args.hub_url, args.token, args.node_id, args.interval)


if __name__ == "__main__":
    main()
