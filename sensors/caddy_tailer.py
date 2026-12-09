#!/usr/bin/env python3
"""Zero-code Caddy JSON access log tailer that streams web probes to RADAR."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import time
from pathlib import Path
from typing import Optional

import httpx


def _extract_ip(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    if s.startswith("["):
        end = s.find("]")
        if end != -1:
            s = s[1:end].strip()
    elif s.count(":") == 1:
        s = s.split(":", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(s)
        if addr.version == 6 and addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return ""


def parse_caddy_json_line(line: str) -> Optional[dict]:
    """Parse a single Caddy JSON access log line into a RADAR sensor event."""
    raw = (line or "").strip()
    if not raw or not raw.startswith("{"):
        return None
    try:
        obj = json.loads(raw)
    except Exception:
        return None

    req = obj.get("request")
    if not isinstance(req, dict):
        return None

    peer_ip = _extract_ip(str(req.get("client_ip") or req.get("remote_ip") or ""))
    if not peer_ip:
        return None

    uri = str(req.get("uri") or "/")
    if "?" in uri:
        path, query = uri.split("?", 1)
    else:
        path, query = uri, ""

    headers = req.get("headers") or {}
    ua_list = headers.get("User-Agent") or headers.get("user-agent") or []
    ua = ua_list[0] if isinstance(ua_list, list) and ua_list else str(ua_list or "")

    return {
        "peer_ip": peer_ip,
        "method": str(req.get("method") or "GET"),
        "path": path,
        "query": query,
        "status_code": int(obj.get("status") or 0),
        "user_agent": ua,
    }


def tail_file(log_path: Path, site: str, radar_url: str, token: str) -> None:
    url = radar_url.rstrip("/") + "/api/v1/sensor/ingest"
    headers = {"X-Radar-Token": token}
    with httpx.Client(timeout=3.0) as client:
        fh = log_path.open("r", encoding="utf-8", errors="replace")
        try:
            fh.seek(0, 2)
            cur_ino = os.fstat(fh.fileno()).st_ino
            last_stat = time.time()
            while True:
                line = fh.readline()
                if not line:
                    time.sleep(0.25)
                    now = time.time()
                    if now - last_stat >= 2.0:
                        last_stat = now
                        try:
                            st = os.stat(log_path)
                            if st.st_ino != cur_ino or st.st_size < fh.tell():
                                fh.close()
                                fh = log_path.open("r", encoding="utf-8", errors="replace")
                                cur_ino = os.fstat(fh.fileno()).st_ino
                        except OSError:
                            pass
                    continue
                parsed = parse_caddy_json_line(line)
                if not parsed:
                    continue
                parsed["site"] = site
                try:
                    client.post(url, headers=headers, json=parsed)
                except Exception:
                    pass
        finally:
            fh.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Tail Caddy JSON access logs into RADAR")
    parser.add_argument("--log", required=True, help="Path to Caddy JSON access.log")
    parser.add_argument("--site", default="caddy-site", help="Site identifier in RADAR")
    parser.add_argument("--radar-url", default="http://127.0.0.1:8765", help="RADAR base URL")
    parser.add_argument("--token", required=True, help="RADAR API token (.radar_token)")
    args = parser.parse_args()
    tail_file(Path(args.log), args.site, args.radar_url, args.token)


if __name__ == "__main__":
    main()
