"""Deception honeypot sandbox and async HTTP tarpit for confined actors."""

from __future__ import annotations

import asyncio
import hashlib
from typing import AsyncGenerator, Dict, Tuple

from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse

from backend.storage import RadarStorage


FAKE_ENV_PAYLOAD = """# Production Config (Deception Honey-Tokens)
APP_ENV=production
APP_KEY=base64:UmFkYXJEZWNlcHRpb25Ib25leVRva2VuMDAwMDAwMDE=
DB_HOST=10.0.42.19
DB_DATABASE=prod_ledger
DB_USERNAME=radar_honey_db
DB_PASSWORD=Tr4pP4ssw0rd_DoNotUse_9912
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7RADAR01
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYRADARKEY99
"""


def build_decoy_response(path: str, method: str) -> Tuple[str, int, str, str]:
    """Return (lure_name, status_code, content_type, body) for a honeypot request."""
    lp = (path or "/").lower()

    if ".env" in lp:
        return ("fake_env_secrets", 200, "text/plain", FAKE_ENV_PAYLOAD)

    if "debug-keys" in lp or "/api/" in lp:
        return (
            "fake_api_keys",
            200,
            "application/json",
            '{"status":"ok","service":"internal-auth","token":"honey_tok_live_89f2a1c4d7e0","expires_in":3600}',
        )

    if "wp-login" in lp or "admin" in lp or "login" in lp:
        if method.upper() == "POST":
            return (
                "fake_admin_login_submit",
                401,
                "text/html",
                "<html><body><h2>Admin Portal</h2><p style='color:red'>Hardware 2FA challenge required. Incident logged.</p></body></html>",
            )
        html = """<!doctype html>
<html><head><title>Internal Admin Console</title></head>
<body style="font-family:monospace;background:#111;color:#ddd;padding:2rem;">
  <h2>Internal Operations Console v4.2</h2>
  <form method="post">
    <label>Username: <input name="username" type="text"/></label><br/><br/>
    <label>Password: <input name="password" type="password"/></label><br/><br/>
    <button type="submit">Authenticate</button>
  </form>
</body></html>"""
        return ("fake_admin_portal", 200, "text/html", html)

    if "backup" in lp or ".sql" in lp:
        return (
            "fake_sql_backup",
            200,
            "text/plain",
            "-- MySQL dump 10.13 (Deception Sandbox)\nCREATE TABLE users (id INT, email VARCHAR(255));\n-- truncated\n",
        )

    # Default endless directory lure
    seed = hashlib.sha256(lp.encode("utf-8", errors="ignore")).hexdigest()[:8]
    html = f"""<!doctype html>
<html><head><title>Index of {lp}</title></head>
<body><h1>Index of {lp}</h1><hr><pre>
<a href="../">../</a>
<a href="archive_{seed}/">archive_{seed}/</a>
<a href="config_{seed}.bak">config_{seed}.bak</a>
<a href="users_{seed}.csv">users_{seed}.csv</a>
</pre><hr></body></html>"""
    return ("fake_dir_index", 200, "text/html", html)


async def handle_honeypot_request(
    request: Request,
    storage: RadarStorage,
    *,
    client_ip: str,
    subpath: str = "/",
    site: str = "honeypot",
) -> HTMLResponse | PlainTextResponse | JSONResponse:
    """Capture attacker request details into honeypot_logs and return convincing decoy output."""
    body_bytes = await request.body()
    body_sample = body_bytes.decode("utf-8", errors="replace")[:2048]
    lure_name, status_code, media_type, body = build_decoy_response(subpath, request.method)

    headers = {k: v for k, v in request.headers.items()}
    session_id = hashlib.sha256(
        f"{client_ip}:{headers.get('user-agent', '')}".encode("utf-8")
    ).hexdigest()[:12]

    storage.record_honeypot_hit(
        ip=client_ip,
        site=site,
        method=request.method,
        path=subpath,
        query=request.url.query or "",
        headers=headers,
        body_sample=body_sample,
        lure_hit=lure_name,
        session_id=session_id,
    )

    if media_type == "application/json":
        return JSONResponse(status_code=status_code, content=__import__("json").loads(body))
    if media_type == "text/html":
        return HTMLResponse(status_code=status_code, content=body)
    return PlainTextResponse(status_code=status_code, content=body)


async def handle_tarpit_response(
    subpath: str = "/",
    *,
    chunks: int = 8,
    delay_seconds: float = 0.75,
) -> StreamingResponse:
    """Stream an intentionally slow fake response to tie up automated scanners without blocking."""
    seed = hashlib.sha256(subpath.encode("utf-8", errors="ignore")).hexdigest()[:8]

    async def _trickle() -> AsyncGenerator[bytes, None]:
        yield f"<!doctype html><html><body><!-- radar tarpit {seed} --><ul>\n".encode("utf-8")
        for idx in range(chunks):
            await asyncio.sleep(delay_seconds)
            yield f'<li><a href="/tarpit/{seed}/node_{idx}/">node_{idx}_{seed}/</a></li>\n'.encode("utf-8")
        yield b"</ul></body></html>\n"

    return StreamingResponse(_trickle(), media_type="text/html")
