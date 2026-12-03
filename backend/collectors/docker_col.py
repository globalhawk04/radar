"""Docker container stats, security posture flags, and log tail collector."""

from __future__ import annotations

import json
import shutil
import subprocess
from typing import Any, Dict, List


def collect_docker_overview() -> Dict[str, Any]:
    """Return running/stopped Docker containers, resource usage, and posture warnings."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return {"available": False, "containers": [], "error": "docker CLI not found"}

    try:
        ps_res = subprocess.run(
            [docker_bin, "ps", "-a", "--no-trunc", "--format", "{{json .}}"],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        if ps_res.returncode != 0:
            return {
                "available": False,
                "containers": [],
                "error": (ps_res.stderr or "docker ps failed").strip(),
            }

        containers: List[Dict[str, Any]] = []
        ids: List[str] = []
        for line in ps_res.stdout.strip().splitlines():
            if not line.strip():
                continue
            item = json.loads(line)
            cid = item.get("ID", "")
            ids.append(cid)
            containers.append(
                {
                    "id": cid[:12],
                    "full_id": cid,
                    "name": item.get("Names", ""),
                    "image": item.get("Image", ""),
                    "state": item.get("State", ""),
                    "status": item.get("Status", ""),
                    "ports": item.get("Ports", ""),
                    "cpu_percent": "0%",
                    "mem_usage": "-",
                    "mem_percent": "0%",
                    "net_io": "-",
                    "pids": "0",
                    "security_flags": [],
                    "networks": {},
                }
            )

        if not containers:
            return {"available": True, "containers": []}

        # Gather live stats for running containers
        stats_map: Dict[str, Dict[str, Any]] = {}
        stats_res = subprocess.run(
            [docker_bin, "stats", "--no-stream", "--format", "{{json .}}"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if stats_res.returncode == 0:
            for line in stats_res.stdout.strip().splitlines():
                if not line.strip():
                    continue
                st = json.loads(line)
                stats_map[st.get("ID", "")[:12]] = st

        # Inspect security posture (privileged, host network, docker.sock mounts) & attached networks
        posture_map: Dict[str, List[str]] = {}
        networks_map: Dict[str, Dict[str, str]] = {}
        inspect_res = subprocess.run(
            [docker_bin, "inspect", *ids[:30]],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        if inspect_res.returncode == 0:
            try:
                inspected = json.loads(inspect_res.stdout)
                for obj in inspected:
                    cid = obj.get("Id", "")[:12]
                    flags: List[str] = []
                    hc = obj.get("HostConfig") or {}
                    if hc.get("Privileged"):
                        flags.append("privileged")
                    if hc.get("NetworkMode") == "host":
                        flags.append("host_network")
                    for m in obj.get("Mounts") or []:
                        src = m.get("Source", "")
                        if "docker.sock" in src:
                            flags.append("docker_sock_mounted")
                        elif src == "/":
                            flags.append("host_root_mounted")
                    posture_map[cid] = sorted(set(flags))

                    nets: Dict[str, str] = {}
                    raw_nets = (obj.get("NetworkSettings") or {}).get("Networks") or {}
                    for net_name, net_info in raw_nets.items():
                        ip_addr = (net_info or {}).get("IPAddress") or ""
                        nets[net_name] = ip_addr
                    networks_map[cid] = nets
            except json.JSONDecodeError:
                pass

        for c in containers:
            st = stats_map.get(c["id"])
            if st:
                c["cpu_percent"] = st.get("CPUPerc", "0%")
                c["mem_usage"] = st.get("MemUsage", "-")
                c["mem_percent"] = st.get("MemPerc", "0%")
                c["net_io"] = st.get("NetIO", "-")
                c["pids"] = st.get("PIDs", "0")
            c["security_flags"] = posture_map.get(c["id"], [])
            c["networks"] = networks_map.get(c["id"], {})

        return {"available": True, "containers": containers}
    except Exception as exc:
        return {"available": False, "containers": [], "error": str(exc)}


def get_container_logs(container_id: str, tail: int = 120) -> Dict[str, Any]:
    """Fetch recent logs for a specific container (validated ID/name)."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return {"ok": False, "logs": "", "error": "docker CLI not found"}
    if not container_id or any(ch in container_id for ch in " ;|&$`\n\r"):
        return {"ok": False, "logs": "", "error": "invalid container identifier"}

    tail = max(10, min(int(tail), 500))
    try:
        res = subprocess.run(
            [docker_bin, "logs", "--tail", str(tail), "--timestamps", container_id],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        combined = (res.stdout or "") + ("\n" + res.stderr if res.stderr else "")
        return {"ok": res.returncode == 0, "logs": combined.strip()}
    except Exception as exc:
        return {"ok": False, "logs": "", "error": str(exc)}
