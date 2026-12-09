"""Auto-Lab: walk every live device and run the Device Lab scan menu on each one.

Runs as a server-side asyncio task (survives closing the browser). Every result is
stored through the same path as a manual Device Lab scan, so clicking any device
afterwards shows its full, explained history.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional

from backend.collectors.scan_lab import PROFILE_ORDER, SCAN_PROFILES

# Profiles that need the device to answer; skipped when "Is It Alive?" says it's down.
_NEEDS_LIVE = {"quick", "services", "scripts", "full_tcp", "os", "udp", "traceroute"}


class AutoLab:
    def __init__(
        self,
        execute: Callable[[str, str], Awaitable[Dict[str, Any]]],
        list_targets: Callable[[], List[Dict[str, Any]]],
        recent_ok_profiles: Callable[[str, float], set],
        profile_available: Callable[[str], tuple],
    ) -> None:
        self._execute = execute
        self._list_targets = list_targets
        self._recent_ok = recent_ok_profiles
        self._available = profile_available
        self._task: Optional[asyncio.Task] = None
        self._stop = False
        self.status: Dict[str, Any] = self._blank()

    @staticmethod
    def _blank() -> Dict[str, Any]:
        return {
            "running": False,
            "started_at": None,
            "finished_at": None,
            "profiles": [],
            "skipped_profiles": {},
            "concurrency": 3,
            "rescan_hours": 24.0,
            "total": 0,
            "done": 0,
            "scans_run": 0,
            "scans_total_est": 0,
            "devices": {},
            "message": "idle",
        }

    @property
    def running(self) -> bool:
        return bool(self._task and not self._task.done())

    def snapshot(self) -> Dict[str, Any]:
        s = dict(self.status)
        s["running"] = self.running
        s["devices"] = {ip: dict(d) for ip, d in self.status["devices"].items()}
        return s

    def start(
        self,
        profiles: Optional[List[str]] = None,
        concurrency: int = 3,
        rescan_hours: float = 24.0,
        include_offline: bool = False,
    ) -> Dict[str, Any]:
        if self.running:
            return {"ok": False, "error": "Auto-Lab is already running", "status": self.snapshot()}
        wanted = [p for p in (profiles or PROFILE_ORDER) if p in SCAN_PROFILES]
        wanted = [p for p in PROFILE_ORDER if p in wanted]
        usable, skipped = [], {}
        for p in wanted:
            ok, why = self._available(p)
            if ok:
                usable.append(p)
            else:
                skipped[p] = why
        if "ping" not in usable and "ping" in SCAN_PROFILES and self._available("ping")[0]:
            usable.insert(1 if usable[:1] == ["names"] else 0, "ping")  # needed to skip dead hosts
        targets = [t for t in self._list_targets() if include_offline or t.get("state") != "OFFLINE"]
        self._stop = False
        self.status = self._blank()
        self.status.update(
            {
                "running": True,
                "started_at": time.time(),
                "profiles": usable,
                "skipped_profiles": skipped,
                "concurrency": max(1, min(int(concurrency), 6)),
                "rescan_hours": float(rescan_hours),
                "total": len(targets),
                "scans_total_est": len(targets) * len(usable),
                "message": f"scanning {len(targets)} device(s)",
                "devices": {
                    t["ip"]: {"ip": t["ip"], "label": t.get("label") or t.get("hostname") or "", "state": "queued", "current": "", "done_profiles": [], "skipped": [], "open_ports": 0, "updated_at": time.time()}
                    for t in targets
                },
            }
        )
        self._task = asyncio.create_task(self._run([t["ip"] for t in targets]))
        return {"ok": True, "status": self.snapshot()}

    def stop(self) -> Dict[str, Any]:
        if not self.running:
            return {"ok": True, "status": self.snapshot()}
        self._stop = True
        self.status["message"] = "stopping after the scans currently running…"
        return {"ok": True, "status": self.snapshot()}

    async def _run(self, ips: List[str]) -> None:
        sem = asyncio.Semaphore(self.status["concurrency"])

        async def one(ip: str) -> None:
            async with sem:
                if self._stop:
                    self.status["devices"][ip]["state"] = "cancelled"
                    return
                await self._scan_device(ip)
                self.status["done"] += 1

        try:
            await asyncio.gather(*(one(ip) for ip in ips))
            self.status["message"] = "stopped" if self._stop else "finished"
        except Exception as exc:  # keep the manager usable after unexpected failures
            self.status["message"] = f"error: {exc}"
        finally:
            self.status["running"] = False
            self.status["finished_at"] = time.time()

    async def _scan_device(self, ip: str) -> None:
        dev = self.status["devices"][ip]
        dev["state"] = "running"
        fresh = self._recent_ok(ip, self.status["rescan_hours"] * 3600) if self.status["rescan_hours"] > 0 else set()
        alive = True
        for prof in self.status["profiles"]:
            if self._stop:
                dev["state"] = "cancelled"
                return
            if prof in fresh:
                dev["skipped"].append({"profile": prof, "why": "scanned recently"})
                continue
            if not alive and prof in _NEEDS_LIVE:
                dev["skipped"].append({"profile": prof, "why": "device did not answer"})
                continue
            dev["current"] = prof
            dev["updated_at"] = time.time()
            try:
                res = await self._execute(prof, ip)
            except Exception as exc:
                res = {"ok": False, "error": str(exc)}
            self.status["scans_run"] += 1
            if prof == "ping" and res.get("ok") and res.get("status") == "down":
                alive = False
            if res.get("ports"):
                dev["open_ports"] = max(dev["open_ports"], len(res["ports"]))
            dev["done_profiles"].append({"profile": prof, "ok": bool(res.get("ok"))})
            dev["updated_at"] = time.time()
        dev["current"] = ""
        dev["state"] = "done" if alive else "offline"
        dev["updated_at"] = time.time()
