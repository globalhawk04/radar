"""SQLite WAL storage for RADAR actors, threat events, honeypot logs, and enforcement."""

from __future__ import annotations

import ipaddress
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


class RadarStorage:
    """Thread-safe SQLite storage with WAL mode."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS actors (
                    ip TEXT PRIMARY KEY,
                    score INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'monitored',
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    event_count INTEGER NOT NULL DEFAULT 0,
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    intel_json TEXT NOT NULL DEFAULT '{}',
                    ban_expires_at REAL
                );

                CREATE TABLE IF NOT EXISTS threat_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    ip TEXT NOT NULL,
                    site TEXT NOT NULL DEFAULT 'local',
                    method TEXT NOT NULL DEFAULT 'GET',
                    path TEXT NOT NULL DEFAULT '',
                    status_code INTEGER NOT NULL DEFAULT 0,
                    user_agent TEXT NOT NULL DEFAULT '',
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    score_delta INTEGER NOT NULL,
                    details TEXT NOT NULL DEFAULT '',
                    raw_sample TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_events_ts ON threat_events(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_events_ip ON threat_events(ip, ts DESC);

                CREATE TABLE IF NOT EXISTS honeypot_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    ip TEXT NOT NULL,
                    site TEXT NOT NULL DEFAULT 'honeypot',
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    query TEXT NOT NULL DEFAULT '',
                    headers_json TEXT NOT NULL DEFAULT '{}',
                    body_sample TEXT NOT NULL DEFAULT '',
                    lure_hit TEXT NOT NULL DEFAULT '',
                    session_id TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_hp_ts ON honeypot_logs(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_hp_ip ON honeypot_logs(ip, ts DESC);

                CREATE TABLE IF NOT EXISTS enforcement_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    ip TEXT NOT NULL,
                    action TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    ttl_seconds INTEGER NOT NULL DEFAULT 0,
                    command TEXT NOT NULL DEFAULT '',
                    success INTEGER NOT NULL DEFAULT 1
                );
                CREATE INDEX IF NOT EXISTS idx_enf_ts ON enforcement_log(ts DESC);

                CREATE TABLE IF NOT EXISTS sites (
                    site_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL DEFAULT '',
                    last_heartbeat REAL NOT NULL,
                    events_total INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS lan_devices (
                    ip TEXT NOT NULL,
                    mac TEXT NOT NULL,
                    iface TEXT NOT NULL DEFAULT '',
                    state TEXT NOT NULL DEFAULT '',
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    trusted INTEGER NOT NULL DEFAULT 0,
                    label TEXT NOT NULL DEFAULT '',
                    vendor TEXT NOT NULL DEFAULT '',
                    hostname TEXT NOT NULL DEFAULT '',
                    is_gateway INTEGER NOT NULL DEFAULT 0,
                    device_type TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (ip, mac)
                );

                CREATE TABLE IF NOT EXISTS host_scans (
                    ip TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL DEFAULT '',
                    vendor TEXT NOT NULL DEFAULT '',
                    ports_json TEXT NOT NULL DEFAULT '[]',
                    os_guess TEXT NOT NULL DEFAULT '',
                    scanned_at REAL NOT NULL,
                    raw_summary TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS scan_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    ip TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    ok INTEGER NOT NULL DEFAULT 0,
                    result_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_scan_runs_ip ON scan_runs(ip, ts);

                CREATE TABLE IF NOT EXISTS security_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    source TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    details TEXT NOT NULL DEFAULT '',
                    acked INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_ts ON security_alerts(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_cat_subj ON security_alerts(category, subject, ts DESC);

                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS spoke_nodes (
                    node_id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL DEFAULT '',
                    os TEXT NOT NULL DEFAULT '',
                    cpu_pct REAL NOT NULL DEFAULT 0,
                    mem_pct REAL NOT NULL DEFAULT 0,
                    disk_pct REAL NOT NULL DEFAULT 0,
                    load_1m REAL NOT NULL DEFAULT 0,
                    listening_ports INTEGER NOT NULL DEFAULT 0,
                    uptime_s INTEGER NOT NULL DEFAULT 0,
                    remote_ip TEXT NOT NULL DEFAULT '',
                    last_seen REAL NOT NULL
                );
                """
            )
            # Safe migrations for pre-existing databases
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(lan_devices)").fetchall()}
            if "vendor" not in cols:
                conn.execute("ALTER TABLE lan_devices ADD COLUMN vendor TEXT NOT NULL DEFAULT ''")
            if "hostname" not in cols:
                conn.execute("ALTER TABLE lan_devices ADD COLUMN hostname TEXT NOT NULL DEFAULT ''")
            if "is_gateway" not in cols:
                conn.execute("ALTER TABLE lan_devices ADD COLUMN is_gateway INTEGER NOT NULL DEFAULT 0")
            if "device_type" not in cols:
                conn.execute("ALTER TABLE lan_devices ADD COLUMN device_type TEXT NOT NULL DEFAULT ''")

    def upsert_site(self, site_id: str, name: Optional[str] = None, url: str = "", inc_events: int = 1) -> None:
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sites(site_id, name, url, last_heartbeat, events_total)
                VALUES(?, ?, ?, ?, ?)
                ON CONFLICT(site_id) DO UPDATE SET
                    name = COALESCE(NULLIF(excluded.name, ''), sites.name),
                    url = COALESCE(NULLIF(excluded.url, ''), sites.url),
                    last_heartbeat = excluded.last_heartbeat,
                    events_total = sites.events_total + ?
                """,
                (site_id, name or site_id, url, now, inc_events, inc_events),
            )

    def list_sites(self) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM sites ORDER BY last_heartbeat DESC").fetchall()
            return [dict(r) for r in rows]

    def record_threat_event(
        self,
        *,
        ip: str,
        site: str,
        method: str,
        path: str,
        status_code: int,
        user_agent: str,
        category: str,
        severity: str,
        score_delta: int,
        details: str = "",
        raw_sample: str = "",
        window_seconds: int = 900,
    ) -> Dict[str, Any]:
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO threat_events(
                    ts, ip, site, method, path, status_code, user_agent,
                    category, severity, score_delta, details, raw_sample
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    ip,
                    site,
                    method[:16],
                    path[:512],
                    int(status_code),
                    user_agent[:256],
                    category,
                    severity,
                    int(score_delta),
                    details[:512],
                    raw_sample[:1024],
                ),
            )

            # Recompute sliding-window score for this actor
            cutoff = now - window_seconds
            row = conn.execute(
                "SELECT COALESCE(SUM(score_delta), 0) AS win_score FROM threat_events WHERE ip = ? AND ts >= ?",
                (ip, cutoff),
            ).fetchone()
            win_score = int(row["win_score"]) if row else int(score_delta)

            existing = conn.execute("SELECT * FROM actors WHERE ip = ?", (ip,)).fetchone()
            if existing:
                tags = set(json.loads(existing["tags_json"] or "[]"))
                tags.add(category)
                conn.execute(
                    """
                    UPDATE actors
                    SET score = ?, last_seen = ?, event_count = event_count + 1, tags_json = ?
                    WHERE ip = ?
                    """,
                    (win_score, now, json.dumps(sorted(tags)), ip),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO actors(ip, score, status, first_seen, last_seen, event_count, tags_json)
                    VALUES (?, ?, 'monitored', ?, ?, 1, ?)
                    """,
                    (ip, win_score, now, now, json.dumps([category])),
                )

            actor = conn.execute("SELECT * FROM actors WHERE ip = ?", (ip,)).fetchone()
            return self._row_to_actor(actor)

    def get_actor(self, ip: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM actors WHERE ip = ?", (ip,)).fetchone()
            return self._row_to_actor(row) if row else None

    def set_actor_status(self, ip: str, status: str, ban_expires_at: Optional[float] = None) -> Dict[str, Any]:
        now = time.time()
        with self._lock, self._connect() as conn:
            existing = conn.execute("SELECT * FROM actors WHERE ip = ?", (ip,)).fetchone()
            if existing:
                conn.execute(
                    "UPDATE actors SET status = ?, last_seen = ?, ban_expires_at = ? WHERE ip = ?",
                    (status, now, ban_expires_at, ip),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO actors(ip, score, status, first_seen, last_seen, event_count, ban_expires_at)
                    VALUES (?, 0, ?, ?, ?, 0, ?)
                    """,
                    (ip, status, now, now, ban_expires_at),
                )
            row = conn.execute("SELECT * FROM actors WHERE ip = ?", (ip,)).fetchone()
            return self._row_to_actor(row)

    def update_actor_intel(self, ip: str, intel: Dict[str, Any]) -> None:
        now = time.time()
        with self._lock, self._connect() as conn:
            existing = conn.execute("SELECT * FROM actors WHERE ip = ?", (ip,)).fetchone()
            if existing:
                conn.execute(
                    "UPDATE actors SET intel_json = ? WHERE ip = ?",
                    (json.dumps(intel), ip),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO actors(ip, score, status, first_seen, last_seen, event_count, intel_json)
                    VALUES (?, 0, 'monitored', ?, ?, 0, ?)
                    """,
                    (ip, now, now, json.dumps(intel)),
                )

    def list_actors(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM actors ORDER BY score DESC, last_seen DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [self._row_to_actor(r) for r in rows]

    def get_actor_decisions(self) -> Dict[str, str]:
        """Return active non-monitored decisions keyed by IP, expiring stale bans."""
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE actors
                SET status = 'monitored', ban_expires_at = NULL
                WHERE status IN ('banned', 'jailed', 'tarpitted')
                  AND ban_expires_at IS NOT NULL
                  AND ban_expires_at <= ?
                """,
                (now,),
            )
            rows = conn.execute(
                "SELECT ip, status FROM actors WHERE status != 'monitored'"
            ).fetchall()
            return {r["ip"]: r["status"] for r in rows}

    def list_threat_events(self, ip: Optional[str] = None, limit: int = 150) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if ip:
                rows = conn.execute(
                    "SELECT * FROM threat_events WHERE ip = ? ORDER BY ts DESC LIMIT ?",
                    (ip, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM threat_events ORDER BY ts DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def record_honeypot_hit(
        self,
        *,
        ip: str,
        site: str,
        method: str,
        path: str,
        query: str,
        headers: Dict[str, str],
        body_sample: str,
        lure_hit: str,
        session_id: str = "",
    ) -> int:
        now = time.time()
        safe_headers = {k: v[:256] for k, v in list(headers.items())[:25]}
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO honeypot_logs(
                    ts, ip, site, method, path, query, headers_json, body_sample, lure_hit, session_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    ip,
                    site,
                    method[:16],
                    path[:512],
                    query[:512],
                    json.dumps(safe_headers),
                    body_sample[:2048],
                    lure_hit[:128],
                    session_id[:64],
                ),
            )
            return int(cur.lastrowid)

    def list_honeypot_logs(self, ip: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if ip:
                rows = conn.execute(
                    "SELECT * FROM honeypot_logs WHERE ip = ? ORDER BY ts DESC LIMIT ?",
                    (ip, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM honeypot_logs ORDER BY ts DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["headers"] = json.loads(d.pop("headers_json", "{}") or "{}")
                out.append(d)
            return out

    def record_enforcement(
        self,
        *,
        ip: str,
        action: str,
        mode: str,
        reason: str,
        ttl_seconds: int = 0,
        command: str = "",
        success: bool = True,
    ) -> None:
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO enforcement_log(ts, ip, action, mode, reason, ttl_seconds, command, success)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (now, ip, action, mode, reason[:256], int(ttl_seconds), command[:512], 1 if success else 0),
            )

    def list_enforcement_log(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM enforcement_log ORDER BY ts DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def _is_randomized_mac(mac: str) -> bool:
        cleaned = (mac or "").replace(":", "").replace("-", "").strip()
        if len(cleaned) < 2:
            return False
        try:
            return bool(int(cleaned[:2], 16) & 0x02)
        except ValueError:
            return False

    def _insert_alert_conn(
        self,
        conn: sqlite3.Connection,
        *,
        now: float,
        source: str,
        severity: str,
        category: str,
        subject: str,
        details: str = "",
        dedupe_seconds: int = 900,
    ) -> Optional[Dict[str, Any]]:
        if dedupe_seconds > 0:
            prev = conn.execute(
                """
                SELECT id FROM security_alerts
                WHERE category = ? AND subject = ? AND ts >= ?
                ORDER BY ts DESC LIMIT 1
                """,
                (category, subject, now - dedupe_seconds),
            ).fetchone()
            if prev:
                return None
        cur = conn.execute(
            """
            INSERT INTO security_alerts(ts, source, severity, category, subject, details, acked)
            VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (now, source[:32], severity[:16], category[:64], subject[:128], details[:512]),
        )
        row = conn.execute("SELECT * FROM security_alerts WHERE id = ?", (cur.lastrowid,)).fetchone()
        return dict(row) if row else None

    def record_security_alert(
        self,
        *,
        source: str,
        severity: str,
        category: str,
        subject: str,
        details: str = "",
        dedupe_seconds: int = 900,
    ) -> Optional[Dict[str, Any]]:
        now = time.time()
        with self._lock, self._connect() as conn:
            return self._insert_alert_conn(
                conn,
                now=now,
                source=source,
                severity=severity,
                category=category,
                subject=subject,
                details=details,
                dedupe_seconds=dedupe_seconds,
            )

    def list_security_alerts(self, limit: int = 100, unacked_only: bool = False) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if unacked_only:
                rows = conn.execute(
                    "SELECT * FROM security_alerts WHERE acked = 0 ORDER BY ts DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM security_alerts ORDER BY acked ASC, ts DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def ack_security_alert(self, alert_id: Optional[int] = None) -> int:
        with self._lock, self._connect() as conn:
            if alert_id is None:
                cur = conn.execute("UPDATE security_alerts SET acked = 1 WHERE acked = 0")
            else:
                cur = conn.execute("UPDATE security_alerts SET acked = 1 WHERE id = ?", (alert_id,))
            return int(cur.rowcount)

    def get_persisted_settings(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT key, value_json FROM app_settings").fetchall()
            out: Dict[str, Any] = {}
            for r in rows:
                try:
                    out[r["key"]] = json.loads(r["value_json"])
                except json.JSONDecodeError:
                    continue
            return out

    def set_persisted_settings(self, values: Dict[str, Any]) -> None:
        now = time.time()
        with self._lock, self._connect() as conn:
            for k, v in values.items():
                conn.execute(
                    """
                    INSERT INTO app_settings(key, value_json, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET
                        value_json = excluded.value_json,
                        updated_at = excluded.updated_at
                    """,
                    (str(k)[:64], json.dumps(v), now),
                )

    def prune_lan_devices(self, max_age_hours: float = 24.0, keep_trusted: bool = True) -> int:
        cutoff = time.time() - max(0.0, float(max_age_hours)) * 3600.0
        with self._lock, self._connect() as conn:
            if keep_trusted:
                cur = conn.execute(
                    """
                    DELETE FROM lan_devices
                    WHERE is_gateway = 0 AND trusted = 0
                      AND state IN ('OFFLINE', 'STALE')
                      AND last_seen < ?
                    """,
                    (cutoff,),
                )
            else:
                cur = conn.execute(
                    """
                    DELETE FROM lan_devices
                    WHERE is_gateway = 0
                      AND state IN ('OFFLINE', 'STALE')
                      AND last_seen < ?
                    """,
                    (cutoff,),
                )
            return int(cur.rowcount)

    def sync_lan_devices(
        self,
        devices: List[Dict[str, Any]],
        *,
        scanned_cidrs: Optional[List[str]] = None,
        stale_offline_seconds: int = 120,
        emit_alerts: bool = False,
        ignore_random_mac: bool = True,
        new_alerts_out: Optional[List[Dict[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        now = time.time()
        active_states = {"REACHABLE", "DELAY", "PROBE", "PERMANENT", ""}
        seen_keys: set[tuple[str, str]] = set()
        seen_ips: set[str] = set()

        with self._lock, self._connect() as conn:
            existing_total = conn.execute("SELECT COUNT(*) AS cnt FROM lan_devices").fetchone()["cnt"]
            for dev in devices:
                ip = (dev.get("ip") or "").strip()
                mac = (dev.get("mac") or "").strip().lower()
                if not ip:
                    continue
                if mac:
                    # Upgrade any L3-only placeholder row for the same IP
                    conn.execute("DELETE FROM lan_devices WHERE ip = ? AND mac = ''", (ip,))
                else:
                    existing_real = conn.execute(
                        "SELECT mac FROM lan_devices WHERE ip = ? AND mac != '' ORDER BY last_seen DESC LIMIT 1",
                        (ip,),
                    ).fetchone()
                    if existing_real:
                        mac = existing_real["mac"]

                state = (dev.get("state") or "REACHABLE").upper()
                is_active = state in active_states
                is_gw = 1 if dev.get("is_gateway") else 0
                seen_keys.add((ip, mac))
                seen_ips.add(ip)

                # Anomaly checks before upserting
                if emit_alerts and mac and is_active:
                    known_for_ip = conn.execute(
                        "SELECT mac, is_gateway, last_seen FROM lan_devices WHERE ip = ? AND mac != '' ORDER BY last_seen DESC LIMIT 1",
                        (ip,),
                    ).fetchone()
                    if known_for_ip and (is_gw or known_for_ip["is_gateway"]) and known_for_ip["mac"] != mac:
                        al = self._insert_alert_conn(
                            conn,
                            now=now,
                            source="lan",
                            severity="critical",
                            category="gateway_mac_change",
                            subject=ip,
                            details=f"Gateway {ip} MAC changed from {known_for_ip['mac']} to {mac} (possible ARP spoof)",
                            dedupe_seconds=300,
                        )
                        if al and new_alerts_out is not None:
                            new_alerts_out.append(al)
                    elif known_for_ip and known_for_ip["mac"] != mac and (now - float(known_for_ip["last_seen"] or 0)) <= 600:
                        al = self._insert_alert_conn(
                            conn,
                            now=now,
                            source="lan",
                            severity="high",
                            category="ip_mac_change",
                            subject=ip,
                            details=f"Host {ip} MAC changed from {known_for_ip['mac']} to {mac} within 10m (possible ARP spoof or NIC swap)",
                            dedupe_seconds=600,
                        )
                        if al and new_alerts_out is not None:
                            new_alerts_out.append(al)

                    if not self._is_randomized_mac(mac):
                        other_active = conn.execute(
                            """
                            SELECT ip FROM lan_devices
                            WHERE mac = ? AND ip != ? AND state IN ('REACHABLE', 'DELAY', 'PROBE') AND last_seen >= ?
                            LIMIT 1
                            """,
                            (mac, ip, now - 120),
                        ).fetchone()
                        if other_active:
                            al = self._insert_alert_conn(
                                conn,
                                now=now,
                                source="lan",
                                severity="medium",
                                category="mac_ip_conflict",
                                subject=mac,
                                details=f"MAC {mac} active on both {other_active['ip']} and {ip}",
                                dedupe_seconds=900,
                            )
                            if al and new_alerts_out is not None:
                                new_alerts_out.append(al)

                already = conn.execute(
                    "SELECT 1 FROM lan_devices WHERE ip = ? AND mac = ?",
                    (ip, mac),
                ).fetchone()

                conn.execute(
                    """
                    INSERT INTO lan_devices(ip, mac, iface, state, first_seen, last_seen, vendor, hostname, is_gateway, device_type)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(ip, mac) DO UPDATE SET
                        iface = COALESCE(NULLIF(excluded.iface, ''), lan_devices.iface),
                        state = excluded.state,
                        last_seen = CASE WHEN ? THEN excluded.last_seen ELSE lan_devices.last_seen END,
                        vendor = COALESCE(NULLIF(excluded.vendor, ''), lan_devices.vendor),
                        hostname = COALESCE(NULLIF(excluded.hostname, ''), lan_devices.hostname),
                        is_gateway = MAX(lan_devices.is_gateway, excluded.is_gateway),
                        device_type = CASE
                            WHEN lan_devices.device_type IN ('', 'unknown') AND excluded.device_type != ''
                            THEN excluded.device_type
                            ELSE lan_devices.device_type
                        END
                    """,
                    (
                        ip,
                        mac,
                        dev.get("iface", ""),
                        state,
                        now,
                        now,
                        dev.get("vendor", ""),
                        dev.get("hostname", ""),
                        is_gw,
                        dev.get("device_type", ""),
                        1 if is_active else 0,
                    ),
                )

                if emit_alerts and not already and existing_total > 0 and not is_gw:
                    if not (ignore_random_mac and self._is_randomized_mac(mac)):
                        label_hint = dev.get("hostname") or dev.get("vendor") or "unknown vendor"
                        al = self._insert_alert_conn(
                            conn,
                            now=now,
                            source="lan",
                            severity="info",
                            category="new_lan_device",
                            subject=f"{ip} ({mac or 'L3'})",
                            details=f"New LAN host discovered: {ip} [{mac or 'no-mac'}] ({label_hint})",
                            dedupe_seconds=1800,
                        )
                        if al and new_alerts_out is not None:
                            new_alerts_out.append(al)

            # Reconcile authoritative active sweeps: hosts inside scanned CIDRs not seen in this sweep become OFFLINE
            if scanned_cidrs:
                nets = []
                for cidr in scanned_cidrs:
                    try:
                        nets.append(ipaddress.ip_network(cidr, strict=False))
                    except ValueError:
                        continue
                if nets:
                    candidates = conn.execute(
                        "SELECT ip, mac, state FROM lan_devices WHERE state != 'OFFLINE'"
                    ).fetchall()
                    for row in candidates:
                        rip, rmac = row["ip"], row["mac"]
                        if (rip, rmac) in seen_keys:
                            continue
                        try:
                            addr = ipaddress.ip_address(rip)
                        except ValueError:
                            continue
                        if any(addr in net for net in nets):
                            conn.execute(
                                "UPDATE lan_devices SET state = 'OFFLINE' WHERE ip = ? AND mac = ?",
                                (rip, rmac),
                            )

            # Decay aged REACHABLE/DELAY/PROBE records that haven't been seen recently
            if stale_offline_seconds > 0:
                conn.execute(
                    """
                    UPDATE lan_devices
                    SET state = 'OFFLINE'
                    WHERE state IN ('REACHABLE', 'DELAY', 'PROBE')
                      AND last_seen < ?
                    """,
                    (now - stale_offline_seconds,),
                )

            rows = conn.execute(
                """
                SELECT * FROM lan_devices
                ORDER BY
                    is_gateway DESC,
                    CASE WHEN state = 'OFFLINE' THEN 2 WHEN state = 'STALE' THEN 1 ELSE 0 END ASC,
                    last_seen DESC
                LIMIT 500
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def set_lan_device_meta(
        self,
        ip: str,
        mac: str,
        *,
        trusted: Optional[bool] = None,
        label: Optional[str] = None,
        device_type: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM lan_devices WHERE ip = ? AND mac = ?", (ip, mac)).fetchone()
            if not row:
                return None
            new_trusted = row["trusted"] if trusted is None else (1 if trusted else 0)
            new_label = row["label"] if label is None else label[:80]
            new_type = row["device_type"] if device_type is None else device_type[:32]
            conn.execute(
                "UPDATE lan_devices SET trusted = ?, label = ?, device_type = ? WHERE ip = ? AND mac = ?",
                (new_trusted, new_label, new_type, ip, mac),
            )
            updated = conn.execute("SELECT * FROM lan_devices WHERE ip = ? AND mac = ?", (ip, mac)).fetchone()
            return dict(updated) if updated else None

    def save_host_scan(
        self,
        *,
        ip: str,
        hostname: str = "",
        vendor: str = "",
        ports: Optional[List[Dict[str, Any]]] = None,
        os_guess: str = "",
        raw_summary: str = "",
    ) -> Dict[str, Any]:
        now = time.time()
        ports_list = ports or []
        with self._lock, self._connect() as conn:
            prev_row = conn.execute("SELECT ports_json FROM host_scans WHERE ip = ?", (ip,)).fetchone()
            prev_ports = set()
            if prev_row and prev_row["ports_json"]:
                try:
                    for p in json.loads(prev_row["ports_json"]):
                        if p.get("port"):
                            prev_ports.add(f"{p.get('proto', 'tcp')}/{p.get('port')}")
                except Exception:
                    pass
            new_ports = {f"{p.get('proto', 'tcp')}/{p.get('port')}" for p in ports_list if p.get("port")}
            if prev_row is not None and new_ports - prev_ports:
                added = sorted(new_ports - prev_ports)
                self._insert_alert_conn(
                    conn,
                    now=now,
                    source="lan",
                    severity="medium",
                    category="host_port_drift",
                    subject=ip,
                    details=f"New open ports on {ip}: {', '.join(added[:8])}",
                    dedupe_seconds=1800,
                )

            conn.execute(
                """
                INSERT INTO host_scans(ip, hostname, vendor, ports_json, os_guess, scanned_at, raw_summary)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    hostname = COALESCE(NULLIF(excluded.hostname, ''), host_scans.hostname),
                    vendor = COALESCE(NULLIF(excluded.vendor, ''), host_scans.vendor),
                    ports_json = excluded.ports_json,
                    os_guess = excluded.os_guess,
                    scanned_at = excluded.scanned_at,
                    raw_summary = excluded.raw_summary
                """,
                (ip, hostname[:256], vendor[:128], json.dumps(ports_list), os_guess[:128], now, raw_summary[:512]),
            )
            if hostname or vendor:
                conn.execute(
                    """
                    UPDATE lan_devices
                    SET hostname = COALESCE(NULLIF(?, ''), hostname),
                        vendor = COALESCE(NULLIF(?, ''), vendor)
                    WHERE ip = ?
                    """,
                    (hostname[:256], vendor[:128], ip),
                )
            row = conn.execute("SELECT * FROM host_scans WHERE ip = ?", (ip,)).fetchone()
            return self._row_to_host_scan(row)

    def clear_threat_data(
        self,
        *,
        ips: Optional[List[str]] = None,
        sites: Optional[List[str]] = None,
        include_alerts: bool = False,
    ) -> Dict[str, int]:
        """Delete threat feed rows. With ips/sites given, only those; otherwise everything."""
        counts: Dict[str, int] = {}
        with self._lock, self._connect() as conn:
            if ips is None and sites is None:
                for t in ("threat_events", "honeypot_logs", "enforcement_log", "actors"):
                    counts[t] = conn.execute(f"DELETE FROM {t}").rowcount
                conn.execute("UPDATE sites SET events_total = 0")
                if include_alerts:
                    counts["security_alerts"] = conn.execute("DELETE FROM security_alerts").rowcount
                return counts
            ips = list(ips or [])
            sites = list(sites or [])
            clauses: List[str] = []
            params: List[Any] = []
            if ips:
                ph_ip = ",".join("?" * len(ips))
                clauses.append(f"ip IN ({ph_ip})")
                params.extend(ips)
            if sites:
                ph_site = ",".join("?" * len(sites))
                clauses.append(f"site IN ({ph_site})")
                params.extend(sites)
            if clauses:
                where_sql = " OR ".join(clauses)
                counts["threat_events"] = conn.execute(
                    f"DELETE FROM threat_events WHERE {where_sql}", params
                ).rowcount
                counts["honeypot_logs"] = conn.execute(
                    f"DELETE FROM honeypot_logs WHERE {where_sql}", params
                ).rowcount
            else:
                counts["threat_events"] = 0
                counts["honeypot_logs"] = 0
            if ips:
                ph_ip = ",".join("?" * len(ips))
                counts["enforcement_log"] = conn.execute(
                    f"DELETE FROM enforcement_log WHERE ip IN ({ph_ip})", ips
                ).rowcount
                counts["actors"] = conn.execute(f"DELETE FROM actors WHERE ip IN ({ph_ip})", ips).rowcount
            else:
                counts["enforcement_log"] = 0
                counts["actors"] = 0
            if sites:
                ph_site = ",".join("?" * len(sites))
                counts["sites"] = conn.execute(
                    f"DELETE FROM sites WHERE site_id IN ({ph_site})", sites
                ).rowcount
            else:
                counts["sites"] = 0
            if include_alerts and ips:
                n = 0
                for ip in ips:
                    n += conn.execute(
                        "DELETE FROM security_alerts WHERE subject = ? OR subject LIKE ?", (ip, f"{ip} %")
                    ).rowcount
                counts["security_alerts"] = n
            return counts

    def add_scan_run(self, ip: str, profile: str, ok: bool, result: Dict[str, Any]) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO scan_runs(ts, ip, profile, ok, result_json) VALUES (?, ?, ?, ?, ?)",
                (time.time(), ip, profile, 1 if ok else 0, json.dumps(result)[:400000]),
            )
            conn.execute(
                "DELETE FROM scan_runs WHERE ip = ? AND id NOT IN (SELECT id FROM scan_runs WHERE ip = ? ORDER BY ts DESC LIMIT 25)",
                (ip, ip),
            )
            return int(cur.lastrowid)

    def list_scan_runs(self, ip: str, limit: int = 25) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scan_runs WHERE ip = ? ORDER BY ts DESC LIMIT ?", (ip, int(limit))
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["result"] = json.loads(d.pop("result_json", "{}") or "{}")
            d["ok"] = bool(d["ok"])
            out.append(d)
        return out

    def get_host_scan(self, ip: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM host_scans WHERE ip = ?", (ip,)).fetchone()
            return self._row_to_host_scan(row) if row else None

    def list_host_scans(self) -> Dict[str, Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM host_scans ORDER BY scanned_at DESC").fetchall()
            return {r["ip"]: self._row_to_host_scan(r) for r in rows}

    @staticmethod
    def _row_to_host_scan(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["ports"] = json.loads(d.pop("ports_json", "[]") or "[]")
        return d

    @staticmethod
    def _row_to_actor(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["tags"] = json.loads(d.pop("tags_json", "[]") or "[]")
        d["intel"] = json.loads(d.pop("intel_json", "{}") or "{}")
        return d

    def upsert_spoke_node(self, node: Dict[str, Any], remote_ip: str = "") -> Dict[str, Any]:
        now = time.time()
        node_id = str(node.get("node_id") or node.get("hostname") or "unknown")[:128]
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO spoke_nodes(
                    node_id, hostname, os, cpu_pct, mem_pct, disk_pct, load_1m,
                    listening_ports, uptime_s, remote_ip, last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    hostname = excluded.hostname,
                    os = excluded.os,
                    cpu_pct = excluded.cpu_pct,
                    mem_pct = excluded.mem_pct,
                    disk_pct = excluded.disk_pct,
                    load_1m = excluded.load_1m,
                    listening_ports = excluded.listening_ports,
                    uptime_s = excluded.uptime_s,
                    remote_ip = excluded.remote_ip,
                    last_seen = excluded.last_seen
                """,
                (
                    node_id,
                    str(node.get("hostname") or node_id)[:128],
                    str(node.get("os") or "")[:128],
                    float(node.get("cpu_pct") or 0),
                    float(node.get("mem_pct") or 0),
                    float(node.get("disk_pct") or 0),
                    float(node.get("load_1m") or 0),
                    int(node.get("listening_ports") or 0),
                    int(node.get("uptime_s") or 0),
                    remote_ip[:64],
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM spoke_nodes WHERE node_id = ?", (node_id,)).fetchone()
            return dict(row) if row else {}

    def list_spoke_nodes(self) -> List[Dict[str, Any]]:
        now = time.time()
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM spoke_nodes ORDER BY last_seen DESC").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["online"] = (now - float(d.get("last_seen") or 0)) <= 120
                out.append(d)
            return out
