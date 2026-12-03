"""Drop-in FastAPI / Starlette middleware to bolt any Python website onto RADAR."""

from __future__ import annotations

import asyncio
import time
from typing import Any, Dict

import httpx
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response

from backend.security.detector import CANARY_PATHS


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
    ) -> None:
        super().__init__(app)
        self.radar_url = radar_url.rstrip("/")
        self.radar_token = radar_token
        self.site = site
        self.sync_interval = sync_interval
        self._decisions: Dict[str, str] = {}
        self._last_sync: float = 0.0
        self._client = httpx.AsyncClient(timeout=2.5)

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

        peer_ip = request.client.host if request.client else "127.0.0.1"
        xff = request.headers.get("x-forwarded-for")
        xri = request.headers.get("x-real-ip")
        path = request.url.path
        decision = self._decisions.get(peer_ip)

        if decision == "banned":
            return JSONResponse(status_code=403, content={"detail": "Access denied by RADAR shield"})

        if decision == "jailed":
            try:
                jail_res = await self._client.request(
                    method=request.method,
                    url=f"{self.radar_url}/jail{path}",
                    params=request.query_params,
                    headers={
                        "X-Forwarded-For": peer_ip,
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

        is_canary = any(path.lower().startswith(cp) for cp in CANARY_PATHS)
        if is_canary:
            asyncio.create_task(
                self._ship_event(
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
            )
            return HTMLResponse("<!-- canary -->", status_code=200)

        response = await call_next(request)
        asyncio.create_task(
            self._ship_event(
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
        )
        return response
