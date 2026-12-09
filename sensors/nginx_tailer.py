#!/usr/bin/env python3
"""Zero-code Nginx / Caddy access log tailer that streams web probes to RADAR."""

from __future__ import annotations

import argparse
import re
import time
from pathlib import Path
from typing import Optional

import httpx


# Matches standard Nginx/Apache combined access log lines
COMBINED_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<target>\S+)[^"]*"\s+'
    r'(?P<status>\d{3})\s+\S+\s+"[^"]*"\s+"(?P<ua>[^"]*)"'
)


def parse_access_line(line: str) -> Optional[dict]:
    m = COMBINED_RE.match(line.strip())
    if not m:
        return None
    target = m.group("target")
    if "?" in target:
        path, query = target.split("?", 1)
    else:
        path, query = target, ""
    return {
        "peer_ip": m.group("ip"),
        "method": m.group("method"),
        "path": path,
        "query": query,
        "status_code": int(m.group("status")),
        "user_agent": m.group("ua"),
    }


def tail_file(log_path: Path, site: str, radar_url: str, token: str) -> None:
    import os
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
                parsed = parse_access_line(line)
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
    parser = argparse.ArgumentParser(description="Tail web access logs into RADAR")
    parser.add_argument("--log", required=True, help="Path to Nginx/Caddy access.log")
    parser.add_argument("--site", default="nginx-site", help="Site identifier in RADAR")
    parser.add_argument("--radar-url", default="http://127.0.0.1:8765", help="RADAR base URL")
    parser.add_argument("--token", required=True, help="RADAR API token (.radar_token)")
    args = parser.parse_args()
    tail_file(Path(args.log), args.site, args.radar_url, args.token)


if __name__ == "__main__":
    main()
