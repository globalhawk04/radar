"""Host & Auth Security: SSH/sudo log watcher, baseline drift detection, and File Integrity Monitoring (FIM)."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import psutil

DEFAULT_FIM_PATHS: List[str] = [
    "/etc/passwd",
    "/etc/group",
    "/etc/hosts",
    "/etc/ssh/sshd_config",
    "/etc/sudoers",
    "/etc/crontab",
]

_SSH_FAIL_RE = re.compile(
    r"(?:Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
    r"|Invalid user (?P<inv_user>\S+) from (?P<inv_ip>[0-9a-fA-F:.]+)"
    r"|Connection (?:closed|reset) by (?:authenticating|invalid) user (?P<c_user>\S+) (?P<c_ip>[0-9a-fA-F:.]+)"
    r"|rhost=(?P<rhost>[0-9a-fA-F:.]+))"
)
_SUDO_FAIL_RE = re.compile(
    r"sudo(?:\[\d+\])?:\s+(?P<user>\S+)\s+:.*(?:NOT in sudoers|authentication failure|3 incorrect password attempts)"
)
_SUDO_CMD_RE = re.compile(
    r"sudo(?:\[\d+\])?:\s+(?P<user>\S+)\s+:.*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)


def parse_auth_log_lines(lines: List[str]) -> Dict[str, Any]:
    """Parse SSH & sudo auth log lines into structured failed-login counts and sudo events."""
    failed_by_ip: Dict[str, Dict[str, Any]] = {}
    sudo_failures: List[Dict[str, str]] = []
    sudo_commands: List[Dict[str, str]] = []

    for raw in lines:
        line = (raw or "").strip()
        if not line:
            continue

        m_ssh = _SSH_FAIL_RE.search(line)
        if m_ssh and ("Failed " in line or "Invalid user" in line or "authenticating user" in line or "authentication failure" in line):
            ip = m_ssh.group("ip") or m_ssh.group("inv_ip") or m_ssh.group("c_ip") or m_ssh.group("rhost") or ""
            user = m_ssh.group("user") or m_ssh.group("inv_user") or m_ssh.group("c_user") or "unknown"
            if ip:
                entry = failed_by_ip.setdefault(ip, {"ip": ip, "count": 0, "users": set(), "sample": line[:220]})
                entry["count"] += 1
                entry["users"].add(user)
            continue

        m_sfail = _SUDO_FAIL_RE.search(line)
        if m_sfail:
            sudo_failures.append({"user": m_sfail.group("user"), "sample": line[:220]})
            continue

        m_scmd = _SUDO_CMD_RE.search(line)
        if m_scmd:
            sudo_commands.append({
                "user": m_scmd.group("user"),
                "target": m_scmd.group("target"),
                "command": m_scmd.group("cmd").strip()[:180],
            })

    ips_list = [
        {"ip": v["ip"], "count": v["count"], "users": sorted(v["users"]), "sample": v["sample"]}
        for v in sorted(failed_by_ip.values(), key=lambda x: x["count"], reverse=True)
    ]
    return {
        "failed_ssh_ips": ips_list,
        "total_ssh_failures": sum(x["count"] for x in ips_list),
        "sudo_failures": sudo_failures[-30:],
        "sudo_commands": sudo_commands[-30:],
        "scanned_at": time.time(),
    }


def _read_recent_auth_lines(limit: int = 200) -> Tuple[List[str], str]:
    """Read recent auth lines from journalctl or /var/log/auth.log."""
    if shutil.which("journalctl"):
        try:
            proc = subprocess.run(
                ["journalctl", "-t", "sshd", "-t", "sudo", "-n", str(limit), "--no-pager", "-o", "short-iso"],
                capture_output=True,
                text=True,
                timeout=4,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.splitlines(), "journalctl"
        except Exception:
            pass
    for path in ("/var/log/auth.log", "/var/log/secure"):
        p = Path(path)
        if p.exists() and os.access(p, os.R_OK):
            try:
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
                return lines[-limit:], path
            except Exception:
                pass
    return [], "unavailable"


def scan_auth_logs(limit: int = 200) -> Dict[str, Any]:
    """Collect and parse recent SSH and sudo authentication activity."""
    lines, source = _read_recent_auth_lines(limit=limit)
    parsed = parse_auth_log_lines(lines)
    parsed["source"] = source
    parsed["lines_read"] = len(lines)
    return parsed


def collect_authorized_keys_hashes() -> Dict[str, str]:
    """Hash readable ~/.ssh/authorized_keys files for root and /home/* users."""
    candidates: List[Path] = [Path("/root/.ssh/authorized_keys")]
    home_dir = Path("/home")
    if home_dir.exists():
        try:
            for user_dir in home_dir.iterdir():
                if user_dir.is_dir():
                    candidates.append(user_dir / ".ssh" / "authorized_keys")
        except OSError:
            pass

    out: Dict[str, str] = {}
    for p in candidates:
        try:
            if p.exists() and p.is_file() and os.access(p, os.R_OK):
                out[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
        except OSError:
            continue
    return out


# ---------------- File Integrity Monitoring (FIM) ----------------

def compute_fim_hashes(paths: Optional[List[str]] = None) -> Dict[str, Dict[str, Any]]:
    """Compute SHA-256, size, mode, and mtime for watched system/config files."""
    target_paths = paths if paths is not None else DEFAULT_FIM_PATHS
    state: Dict[str, Dict[str, Any]] = {}
    for raw_p in target_paths:
        p = Path(raw_p.strip())
        if not str(p):
            continue
        key = str(p)
        try:
            if not p.exists():
                state[key] = {"exists": False, "readable": False}
                continue
            if not p.is_file():
                continue
            st = p.stat()
            if os.access(p, os.R_OK):
                digest = hashlib.sha256(p.read_bytes()).hexdigest()
                state[key] = {
                    "exists": True,
                    "readable": True,
                    "sha256": digest,
                    "size": st.st_size,
                    "mtime": round(st.st_mtime, 3),
                    "mode": oct(st.st_mode & 0o777),
                }
            else:
                state[key] = {
                    "exists": True,
                    "readable": False,
                    "size": st.st_size,
                    "mtime": round(st.st_mtime, 3),
                    "mode": oct(st.st_mode & 0o777),
                }
        except OSError as exc:
            state[key] = {"exists": True, "readable": False, "error": str(exc)}
    return state


def diff_fim_hashes(baseline: Dict[str, Dict[str, Any]], current: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Compare current FIM state against a saved baseline."""
    modified: List[Dict[str, Any]] = []
    added: List[str] = []
    removed: List[str] = []

    all_keys = sorted(set(baseline.keys()) | set(current.keys()))
    for k in all_keys:
        b = baseline.get(k)
        c = current.get(k)
        if b is None or not b.get("exists"):
            if c and c.get("exists"):
                added.append(k)
            continue
        if c is None or not c.get("exists"):
            removed.append(k)
            continue
        if b.get("readable") and c.get("readable"):
            if b.get("sha256") != c.get("sha256") or b.get("mode") != c.get("mode"):
                modified.append({
                    "path": k,
                    "old_sha256": (b.get("sha256") or "")[:12],
                    "new_sha256": (c.get("sha256") or "")[:12],
                    "old_mode": b.get("mode"),
                    "new_mode": c.get("mode"),
                })
        elif b.get("mtime") != c.get("mtime") or b.get("size") != c.get("size") or b.get("mode") != c.get("mode"):
            modified.append({
                "path": k,
                "old_mtime": b.get("mtime"),
                "new_mtime": c.get("mtime"),
                "old_mode": b.get("mode"),
                "new_mode": c.get("mode"),
            })

    return {
        "modified": modified,
        "added": added,
        "removed": removed,
        "has_changes": bool(modified or added or removed),
        "checked_at": time.time(),
    }


# ---------------- Host Baseline & Drift Detection ----------------

def _list_listening_ports() -> List[str]:
    ports = set()
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == "LISTEN" and conn.laddr:
                proto = "tcp" if conn.type == 1 else "udp"
                ports.add(f"{proto}:{conn.laddr.ip}:{conn.laddr.port}")
    except Exception:
        pass
    return sorted(ports)


def _list_systemd_services() -> List[str]:
    if not shutil.which("systemctl"):
        return []
    try:
        proc = subprocess.run(
            ["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager"],
            capture_output=True,
            text=True,
            timeout=4,
        )
        if proc.returncode != 0:
            return []
        services = []
        for line in proc.stdout.splitlines():
            parts = line.split()
            if parts and parts[0].endswith(".service"):
                services.append(parts[0])
        return sorted(set(services))
    except Exception:
        return []


def _list_cron_entries() -> List[str]:
    entries: List[str] = []
    cron_paths: List[Path] = [Path("/etc/crontab")]
    cron_d = Path("/etc/cron.d")
    if cron_d.exists() and cron_d.is_dir():
        try:
            cron_paths.extend(sorted(p for p in cron_d.iterdir() if p.is_file()))
        except OSError:
            pass
    for p in cron_paths:
        if p.exists() and os.access(p, os.R_OK):
            try:
                for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                    s = line.strip()
                    if s and not s.startswith("#"):
                        entries.append(f"{p.name}: {s[:140]}")
            except OSError:
                continue
    return sorted(set(entries))


def collect_host_baseline(docker_containers: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Capture a snapshot of listening ports, running systemd services, cron entries, and Docker postures."""
    docker_summary: List[str] = []
    for c in docker_containers or []:
        name = c.get("name") or c.get("id") or "unknown"
        flags = ",".join(sorted(c.get("security_flags") or []))
        docker_summary.append(f"{name}|{c.get('image', '')}|{c.get('state', '')}|{flags}")

    return {
        "captured_at": time.time(),
        "listening_ports": _list_listening_ports(),
        "systemd_services": _list_systemd_services(),
        "cron_entries": _list_cron_entries(),
        "docker_posture": sorted(docker_summary),
        "authorized_keys": collect_authorized_keys_hashes(),
    }


def diff_baselines(baseline: Dict[str, Any], current: Dict[str, Any]) -> Dict[str, Any]:
    """Diff two host baselines to surface added/removed ports, services, crons, Docker changes, and SSH keys."""
    b_ports = set(baseline.get("listening_ports") or [])
    c_ports = set(current.get("listening_ports") or [])

    b_svcs = set(baseline.get("systemd_services") or [])
    c_svcs = set(current.get("systemd_services") or [])

    b_crons = set(baseline.get("cron_entries") or [])
    c_crons = set(current.get("cron_entries") or [])

    b_doc = set(baseline.get("docker_posture") or [])
    c_doc = set(current.get("docker_posture") or [])

    b_keys = baseline.get("authorized_keys") or {}
    c_keys = current.get("authorized_keys") or {}
    changed_keys = [
        p for p in set(b_keys.keys()) | set(c_keys.keys()) if b_keys.get(p) != c_keys.get(p)
    ]

    added_ports = sorted(c_ports - b_ports)
    removed_ports = sorted(b_ports - c_ports)
    added_services = sorted(c_svcs - b_svcs)
    removed_services = sorted(b_svcs - c_svcs)
    added_crons = sorted(c_crons - b_crons)
    docker_changes = sorted(c_doc ^ b_doc)

    has_drift = bool(added_ports or added_services or added_crons or docker_changes or changed_keys)
    return {
        "added_ports": added_ports,
        "removed_ports": removed_ports,
        "added_services": added_services,
        "removed_services": removed_services,
        "added_crons": added_crons,
        "docker_changes": docker_changes,
        "changed_authorized_keys": sorted(changed_keys),
        "has_drift": has_drift,
        "checked_at": time.time(),
    }
