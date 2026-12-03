"""Router geo-cache: remember roughly where each router you connect to lives.

A router's MAC address (its BSSID) is stable across visits to the same
physical place — unlike your own client MAC, which modern OSes randomize per
network, routers don't rotate theirs. That makes it the natural cache key
for "have I been here before?".

The first time RADAR sees a new gateway MAC, it can make a single outbound
call to a public IP-geolocation service using *your current public IP*
(never the router's private IP) to suggest an approximate city/region fix.
That suggestion — or a fully manual entry — is then cached forever in
`router_locations` and never looked up again for that MAC. Set
RADAR_GEOCACHE_AUTO=0 to disable the outbound call entirely and go
fully manual/offline.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

import httpx


def normalize_mac(mac: str) -> str:
    """Lowercase and strip a MAC to a consistent cache key."""
    return re.sub(r"[^0-9a-fA-F:]", "", (mac or "").strip()).lower()


async def lookup_public_ip_location(timeout: float = 4.0) -> Optional[Dict[str, Any]]:
    """Best-effort, single-shot public-IP geolocation. Returns None on any failure.

    Tries ipinfo.io first (HTTPS, no key needed on the free tier), then falls
    back to ip-api.com (HTTP-only on its free tier). Never raises — a failed
    or rate-limited lookup just means the caller falls back to manual entry.
    """
    async with httpx.AsyncClient(timeout=timeout) as client:
        try:
            resp = await client.get("https://ipinfo.io/json")
            if resp.status_code == 200:
                data = resp.json()
                lat_s, _, lon_s = (data.get("loc") or "").partition(",")
                if lat_s and lon_s:
                    return {
                        "lat": float(lat_s),
                        "lon": float(lon_s),
                        "city": data.get("city", ""),
                        "region": data.get("region", ""),
                        "country": data.get("country", ""),
                        "public_ip": data.get("ip", ""),
                        "provider": "ipinfo.io",
                    }
        except Exception:
            pass

        try:
            resp = await client.get("http://ip-api.com/json/")
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "success" and data.get("lat") is not None:
                    return {
                        "lat": float(data["lat"]),
                        "lon": float(data["lon"]),
                        "city": data.get("city", ""),
                        "region": data.get("regionName", ""),
                        "country": data.get("countryCode", ""),
                        "public_ip": data.get("query", ""),
                        "provider": "ip-api.com",
                    }
        except Exception:
            pass

    return None
