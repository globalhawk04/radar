"""Drop-in FastAPI / Starlette middleware to bolt any Python website onto RADAR."""

from __future__ import annotations

import asyncio
import ipaddress
import time
from typing import Any, Dict, Optional, Sequence, Set

import httpx
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response

DEFAULT_CANARY_PATHS = (
    "/.env.production.bak",
    "/internal-admin-backup",
    "/api/v1/debug-keys",
    "/backup.sql.gz",
    "/wp-config.php~",
    "/admin-secret-vault",
)


def _normalize_ip(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return s
    try:
        addr = ipaddress.ip_address(s)
        if addr.version == 6 and addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return s


class RadarMiddleware(BaseHTTPMiddleware):
    """Inspects web requests, enforces RADAR jail/tarpit/ban decisions, and ships telemetry."""

    def __init__(
        self,
        app: Any,
        *,
        radar_url: str = "http://127.0.0.1:8765",
        radar_token: str = "",
        site: str = "python-site",
        sync_interval: float = 5.0,
        canary_paths: Optional[Sequence[str]] = None,
        trust_proxy: bool = False,
    ) -> None:
        super().__init__(app)
        self.radar_url = radar_url.rstrip("/")
        self.radar_token = radar_token
        self.site = site
        self.sync_interval = sync_interval
        self.canary_paths = tuple(canary_paths) if canary_paths is not None else DEFAULT_CANARY_PATHS
        self.trust_proxy = trust_proxy
        self._decisions: Dict[str, str] = {}
        self._last_sync: float = 0.0
        self._client = httpx.AsyncClient(timeout=2.5)
        self._tasks: Set[asyncio.Task[Any]] = set()

    async def close(self) -> None:
        await self._client.aclose()

    def _spawn_ship(self, payload: Dict[str, Any]) -> None:
        task = asyncio.create_task(self._ship_event(payload))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _maybe_sync_decisions(self) -> None:
        now = time.time()
        if now - self._last_sync < self.sync_interval:
            return
        self._last_sync = now
        try:
            res = await self._client.get(
                f"{self.radar_url}/api/v1/sensor/decisions",
                headers={"X-Radar-Token": self.radar_token},
            )
            if res.status_code == 200:
                self._decisions = (res.json() or {}).get("decisions") or {}
        except Exception:
            pass

    async def _ship_event(self, payload: Dict[str, Any]) -> None:
        try:
            await self._client.post(
                f"{self.radar_url}/api/v1/sensor/ingest",
                headers={"X-Radar-Token": self.radar_token},
                json=payload,
            )
        except Exception:
            pass

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        await self._maybe_sync_decisions()

        peer_ip = _normalize_ip(request.client.host if request.client else "127.0.0.1")
        xff = request.headers.get("x-forwarded-for")
        xri = request.headers.get("x-real-ip")
        client_ip = peer_ip
        if self.trust_proxy:
            fwd = (xff.split(",")[0].strip() if xff else "") or (xri.strip() if xri else "")
            if fwd:
                client_ip = _normalize_ip(fwd)
        path = request.url.path
        decision = self._decisions.get(client_ip) or self._decisions.get(peer_ip)

        if decision == "banned":
            return JSONResponse(status_code=403, content={"detail": "Access denied by RADAR shield"})

        if decision == "jailed":
            try:
                jail_res = await self._client.request(
                    method=request.method,
                    url=f"{self.radar_url}/jail{path}",
                    params=request.query_params,
                    headers={
                        "X-Forwarded-For": client_ip,
                        "X-Radar-Site": self.site,
                        "User-Agent": request.headers.get("user-agent", ""),
                    },
                    content=await request.body(),
                )
                return Response(
                    content=jail_res.content,
                    status_code=jail_res.status_code,
                    media_type=jail_res.headers.get("content-type", "text/html"),
                )
            except Exception:
                return HTMLResponse("<h1>403 Forbidden</h1>", status_code=403)

        if decision == "tarpitted":
            await asyncio.sleep(2.0)

        is_canary = any(path.lower().startswith(cp) for cp in self.canary_paths)
        if is_canary:
            self._spawn_ship(
                {
                    "site": self.site,
                    "peer_ip": peer_ip,
                    "x_forwarded_for": xff,
                    "x_real_ip": xri,
                    "method": request.method,
                    "path": path,
                    "query": request.url.query,
                    "status_code": 200,
                    "user_agent": request.headers.get("user-agent", ""),
                    "canary_triggered": True,
                }
            )
            return HTMLResponse("<!-- canary -->", status_code=200)

        response = await call_next(request)
        self._spawn_ship(
            {
                "site": self.site,
                "peer_ip": peer_ip,
                "x_forwarded_for": xff,
                "x_real_ip": xri,
                "method": request.method,
                "path": path,
                "query": request.url.query,
                "status_code": response.status_code,
                "user_agent": request.headers.get("user-agent", ""),
                "canary_triggered": False,
            }
        )
        return response
