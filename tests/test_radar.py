"""Comprehensive verification tests for RADAR Phases 1-3."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.collectors.network import derive_safe_scan_cidr, parse_ip_neigh, parse_ss_output
from backend.collectors.passive_lan import (
    build_nbstat_query,
    parse_ip6_neigh,
    parse_nbstat_response,
    parse_ssdp_response,
)
from backend.collectors.router_sync import parse_dnsmasq_leases, parse_ethers, parse_router_lease_payload
from backend.collectors.system import (
    collect_gpu_metrics,
    collect_system_metrics,
    evaluate_process_anomalies,
    record_telemetry_point,
)
from backend.security.notifier import build_webhook_payload
from backend.collectors.topology import (
    _derive_safe_arp_target,
    build_network_topology,
    classify_device_type,
    lookup_mac_vendor,
    parse_arp_scan_output,
    parse_avahi_browse,
    parse_default_routes,
    parse_ip_addr_json,
    parse_nmap_mac_prefixes,
    parse_nmap_ping_xml,
    parse_nmap_xml,
)
from backend.config import settings
from backend.security.containment import ContainmentManager
from backend.security.detector import ThreatDetector, resolve_client_ip
from backend.security.honeypot import build_decoy_response
from backend.security.reporting import build_abuse_report
from backend.storage import RadarStorage
from sensors.nginx_tailer import parse_access_line


def test_phase1_system_and_gpu_collectors():
    sys_m = collect_system_metrics()
    assert sys_m["cpu"]["core_count"] >= 1
    assert sys_m["memory"]["total_gb"] > 0

    gpu_m = collect_gpu_metrics()
    assert "available" in gpu_m
    if gpu_m["available"]:
        assert len(gpu_m["gpus"]) >= 1


def test_phase1_process_anomaly_flags():
    assert "suspicious_spawn" in evaluate_process_anomalies(
        name="bash", parent_name="nginx", exe="/bin/bash", cmdline="/bin/bash -i"
    )
    assert "deleted_binary" in evaluate_process_anomalies(
        name="implant", parent_name="systemd", exe="/tmp/implant (deleted)", cmdline="implant"
    )
    assert "tmp_execution" in evaluate_process_anomalies(
        name="miner", parent_name="systemd", exe="/dev/shm/miner", cmdline="/dev/shm/miner"
    )
    assert (
        evaluate_process_anomalies(
            name="python3", parent_name="bash", exe="/usr/bin/python3", cmdline="python3 app.py"
        )
        == []
    )


def test_phase1_network_parsers_and_safe_cidr():
    ss_sample = """
    tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=101,fd=6))
    tcp LISTEN 0 128 127.0.0.1:8765 0.0.0.0:* users:(("python3",pid=202,fd=7))
    tcp ESTAB 0 0 10.0.0.5:41234 198.51.100.9:4444 users:(("sh",pid=303,fd=3))
    tcp ESTAB 0 0 10.0.0.5:80 203.0.113.55:51234 users:(("nginx",pid=101,fd=9))
    """
    parsed = parse_ss_output(ss_sample)
    assert len(parsed["listening"]) == 2
    assert parsed["listening"][0]["exposed_all_interfaces"] is True
    assert parsed["connections"][0]["anomaly"] == "unusual_port:4444"
    assert parsed["connections"][0]["direction"] == "outbound"
    assert parsed["connections"][1]["direction"] == "inbound"

    neigh_sample = "192.168.1.1 dev wlp0s20f3 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
    devs = parse_ip_neigh(neigh_sample)
    assert devs == [{"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:ff", "iface": "wlp0s20f3", "state": "REACHABLE"}]

    # Ensure a /14 interface is safely capped to a /24 scan
    assert derive_safe_scan_cidr("10.246.244.145", 14) == "10.246.244.0/24"
    assert derive_safe_scan_cidr("192.168.10.42", 26) == "192.168.10.0/26"


def test_phase2_client_ip_spoofing_protection():
    # Untrusted remote peer cannot spoof X-Forwarded-For
    assert resolve_client_ip("198.51.100.77", x_forwarded_for="127.0.0.1") == "198.51.100.77"
    # Trusted local proxy peer CAN pass X-Forwarded-For
    assert resolve_client_ip("127.0.0.1", x_forwarded_for="203.0.113.55") == "203.0.113.55"


def test_phase2_detection_scoring_and_canary(tmp_path: Path):
    st = RadarStorage(tmp_path / "test.db")
    det = ThreatDetector(st)

    clean = det.evaluate_http_event(
        ip="203.0.113.10", site="shop", method="GET", path="/products", status_code=200, user_agent="Mozilla/5.0"
    )
    assert clean["flagged"] is False

    # Canary hit triggers immediate high score & jail recommendation
    canary = det.evaluate_http_event(
        ip="203.0.113.11",
        site="shop",
        method="GET",
        path="/internal-admin-backup",
        status_code=200,
        user_agent="nuclei",
    )
    assert canary["flagged"] is True
    assert canary["actor"]["score"] >= 100
    assert canary["recommended_action"] == "banned"

    # SQLi + recon
    sqli = det.evaluate_http_event(
        ip="203.0.113.12",
        site="shop",
        method="GET",
        path="/search",
        query="q=' UNION SELECT password FROM users--",
        status_code=400,
        user_agent="Mozilla/5.0",
    )
    assert sqli["flagged"] is True
    assert any(f["category"] == "sqli_probe" for f in sqli["findings"])
    assert sqli["recommended_action"] == "tarpitted"


def test_phase3_containment_allowlist_and_dry_run_nft(tmp_path: Path):
    st = RadarStorage(tmp_path / "contain.db")
    cm = ContainmentManager(st)

    # Loopback cannot be banned
    loop_res = cm.apply_action(ip="127.0.0.1", action="ban", reason="test")
    assert loop_res["ok"] is False
    assert loop_res["blocked_by_allowlist"] is True

    # Explicit allowlist protects external IP from ban
    cm.apply_action(ip="198.51.100.5", action="allowlist", reason="admin_home")
    protect_res = cm.apply_action(ip="198.51.100.5", action="ban", reason="accident")
    assert protect_res["ok"] is False

    # Ban in dry-run produces nft command without modifying firewall
    prev_armed = settings.firewall_armed
    settings.firewall_armed = False
    try:
        ban_res = cm.apply_action(ip="203.0.113.99", action="ban", reason="sqli", ttl_seconds=600)
        assert ban_res["ok"] is True
        assert ban_res["mode"] == "dry_run"
        assert "nft add element inet radar_shield blocked_v4" in ban_res["command"]
        assert st.get_actor_decisions()["203.0.113.99"] == "banned"
    finally:
        settings.firewall_armed = prev_armed


def test_phase3_honeypot_decoy_and_abuse_report(tmp_path: Path):
    st = RadarStorage(tmp_path / "report.db")
    det = ThreatDetector(st)
    det.evaluate_http_event(
        ip="203.0.113.42",
        site="portal",
        method="GET",
        path="/.env",
        status_code=404,
        user_agent="nikto",
    )
    st.record_honeypot_hit(
        ip="203.0.113.42",
        site="portal",
        method="POST",
        path="/admin",
        query="",
        headers={"user-agent": "nikto"},
        body_sample="username=admin&password=123",
        lure_hit="fake_admin_login_submit",
    )
    lure, status, _, body = build_decoy_response("/.env", "GET")
    assert lure == "fake_env_secrets"
    assert status == 200
    assert "AKIAIOSFODNN7RADAR01" in body

    pkt = build_abuse_report("203.0.113.42", st)
    assert pkt["event_count"] >= 2
    assert pkt["honeypot_hits"] == 1
    assert "203.0.113.42" in pkt["report_text"]


def test_nginx_access_line_parser():
    line = '203.0.113.8 - - [02/Dec/2026:15:40:00 -0600] "GET /.env?foo=bar HTTP/1.1" 404 153 "-" "sqlmap/1.7"'
    parsed = parse_access_line(line)
    assert parsed == {
        "peer_ip": "203.0.113.8",
        "method": "GET",
        "path": "/.env",
        "query": "foo=bar",
        "status_code": 404,
        "user_agent": "sqlmap/1.7",
    }


def test_api_auth_and_end_to_end_routes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import backend.app as radar_app

    test_storage = RadarStorage(tmp_path / "api.db")
    monkeypatch.setattr(radar_app, "storage", test_storage)
    monkeypatch.setattr(radar_app, "detector", ThreatDetector(test_storage))
    monkeypatch.setattr(radar_app, "containment", ContainmentManager(test_storage))

    client = TestClient(radar_app.app, client=("127.0.0.1", 50000))
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/threats/overview").status_code == 401

    hdr = {"X-Radar-Token": settings.api_token}
    assert client.get("/api/system/snapshot", headers=hdr).status_code == 200
    assert client.get("/api/threats/overview", headers=hdr).status_code == 200

    ingest = client.post(
        "/api/v1/sensor/ingest",
        headers=hdr,
        json={
            "site": "my-blog",
            "peer_ip": "203.0.113.70",
            "method": "GET",
            "path": "/internal-admin-backup",
            "status_code": 200,
            "user_agent": "ffuf",
            "canary_triggered": True,
        },
    )
    assert ingest.status_code == 200
    assert ingest.json()["evaluation"]["flagged"] is True

    # Trusted local proxy forwarding to jail captures attacker IP
    jail = client.post(
        "/jail/admin/login",
        headers={"X-Forwarded-For": "203.0.113.70"},
        data={"username": "root", "password": "toor"},
    )
    assert jail.status_code == 401
    assert len(test_storage.list_honeypot_logs(ip="203.0.113.70")) == 1

    # Untrusted peer cannot spoof X-Forwarded-For on jail
    untrusted_client = TestClient(radar_app.app, client=("198.51.100.88", 50000))
    untrusted_client.get("/jail/.env", headers={"X-Forwarded-For": "1.2.3.4"})
    assert len(test_storage.list_honeypot_logs(ip="1.2.3.4")) == 0
    assert len(test_storage.list_honeypot_logs(ip="198.51.100.88")) == 1

    # Built-in simulator & report packet
    sim = client.post("/api/threats/simulate", headers=hdr)
    assert sim.status_code == 200
    rep = client.get("/api/threats/report/203.0.113.70", headers=hdr)
    assert rep.status_code == 200
    assert "203.0.113.70" in rep.json()["report_text"]


def test_topology_oui_route_nmap_and_graph(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # OUI parsing + locally administered MAC detection
    oui = parse_nmap_mac_prefixes("# comment\nF4BD9E Cisco Systems\n002272 American Micro-Fuel Device\n")
    assert lookup_mac_vendor("f4:bd:9e:11:22:33", oui_table=oui) == "Cisco Systems"
    assert lookup_mac_vendor("02:aa:bb:cc:dd:ee", oui_table=oui) == "Private / Randomized MAC"

    # Gateway & interface parsing
    gws = parse_default_routes('[{"dst":"default","gateway":"10.244.0.1","dev":"wlp0s20f3","protocol":"dhcp","metric":600}]')
    assert gws == [{"ip": "10.244.0.1", "iface": "wlp0s20f3", "protocol": "dhcp", "metric": 600}]

    ifaces = parse_ip_addr_json(
        '[{"ifname":"lo","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]},'
        '{"ifname":"wlp0s20f3","operstate":"UP","address":"aa:bb:cc:dd:ee:ff","addr_info":[{"family":"inet","local":"10.246.244.145","prefixlen":14}]},'
        '{"ifname":"docker0","operstate":"UP","address":"02:42:ac:11:00:01","addr_info":[{"family":"inet","local":"172.17.0.1","prefixlen":16}]}]'
    )
    assert [i["ifname"] for i in ifaces] == ["wlp0s20f3", "docker0"]
    assert ifaces[1]["is_docker_bridge"] is True

    # Nmap XML + arp-scan parsers
    xml_sample = """<?xml version="1.0"?>
    <nmaprun><host><status state="up"/>
      <address addr="10.244.0.1" addrtype="ipv4"/>
      <address addr="f4:bd:9e:11:22:33" addrtype="mac" vendor="Cisco Systems"/>
      <hostnames><hostname name="gateway.lan" type="PTR"/></hostnames>
      <ports>
        <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
        <port protocol="tcp" portid="80"><state state="closed"/><service name="http"/></port>
      </ports>
    </host></nmaprun>"""
    parsed_xml = parse_nmap_xml(xml_sample)
    assert parsed_xml["ok"] is True
    assert parsed_xml["hostname"] == "gateway.lan"
    assert len(parsed_xml["ports"]) == 1
    assert parsed_xml["ports"][0]["port"] == 22

    arp_devs = parse_arp_scan_output("10.244.0.1\tf4:bd:9e:11:22:33\tCisco Systems\n")
    assert arp_devs == [{"ip": "10.244.0.1", "mac": "f4:bd:9e:11:22:33", "vendor": "Cisco Systems", "state": "REACHABLE"}]
    assert _derive_safe_arp_target({"interfaces": ifaces}, "wlp0s20f3") == "10.246.244.0/24"

    # Topology builder + storage + API routes
    st = RadarStorage(tmp_path / "topo.db")
    st.sync_lan_devices(
        [
            {"ip": "10.244.0.1", "mac": "f4:bd:9e:11:22:33", "iface": "wlp0s20f3", "state": "REACHABLE", "vendor": "Cisco Systems", "is_gateway": True},
            {"ip": "10.246.244.50", "mac": "00:22:72:01:02:03", "iface": "wlp0s20f3", "state": "REACHABLE", "vendor": "American Micro-Fuel Device"},
        ]
    )
    st.save_host_scan(ip="10.244.0.1", hostname="gateway.lan", vendor="Cisco Systems", ports=parsed_xml["ports"], raw_summary="22/tcp(ssh)")

    topo = build_network_topology(
        host_ctx={"hostname": "pop-os", "gateways": gws, "interfaces": ifaces},
        lan_devices=st.sync_lan_devices([]),
        sockets={
            "listening": [{"local_port": "8765"}],
            "connections": [
                {"peer_ip": "203.0.113.99", "peer_port": "4444", "process": "nc", "anomaly": "unusual_port:4444", "direction": "outbound"},
                {"peer_ip": "142.251.154.7", "peer_port": "443", "process": "chrome", "anomaly": None, "direction": "outbound"},
                {"peer_ip": "198.51.100.77", "peer_port": "55111", "local_port": "8765", "process": "python3", "anomaly": None, "direction": "inbound"},
            ],
        },
        docker_overview={"containers": [{"id": "abc123", "name": "web", "image": "nginx", "state": "running", "networks": {"bridge": "172.17.0.2"}, "security_flags": []}]},
        actors=[],
        host_scans=st.list_host_scans(),
    )
    roles = {n["id"]: n["role"] for n in topo["nodes"]}
    node_by_id = {n["id"]: n for n in topo["nodes"]}
    assert roles["gw:10.244.0.1"] == "gateway"
    assert node_by_id["gw:10.244.0.1"]["is_gateway"] is True
    assert roles["host:local"] == "host"
    assert node_by_id["host:local"]["is_self"] is True
    assert roles["lan:10.246.244.50"] == "lan"
    assert roles["ctr:abc123"] == "container"
    assert roles["ext:203.0.113.99"] == "threat"
    assert roles["ext:198.51.100.77"] == "inbound"
    assert roles["app:chrome"] == "app_egress"
    assert node_by_id["app:chrome"]["peer_count"] == 1

    import backend.app as radar_app

    monkeypatch.setattr(radar_app, "storage", st)
    monkeypatch.setattr(radar_app, "detector", ThreatDetector(st))
    monkeypatch.setattr(radar_app, "containment", ContainmentManager(st))
    monkeypatch.setattr(radar_app, "scan_host_ports", lambda ip, top_ports=100: {**parsed_xml, "ip": ip})

    client = TestClient(radar_app.app, client=("127.0.0.1", 50000))
    hdr = {"X-Radar-Token": settings.api_token}

    topo_resp = client.get("/api/network/topology", headers=hdr)
    assert topo_resp.status_code == 200
    assert "nodes" in topo_resp.json()["topology"]

    scan_resp = client.post("/api/network/host-scan", headers=hdr, json={"ip": "10.246.244.50", "top_ports": 50})
    assert scan_resp.status_code == 200
    assert scan_resp.json()["saved"]["ip"] == "10.246.244.50"

    meta_resp = client.post(
        "/api/network/device-meta",
        headers=hdr,
        json={"ip": "10.246.244.50", "mac": "00:22:72:01:02:03", "trusted": True, "label": "Office Printer", "device_type": "printer"},
    )
    assert meta_resp.status_code == 200
    assert meta_resp.json()["device"]["label"] == "Office Printer"
    assert meta_resp.json()["device"]["trusted"] == 1
    assert meta_resp.json()["device"]["device_type"] == "printer"

    # Device type classification (name, mDNS, ports, vendor)
    avahi_sample = "=;wlp0s20f3;IPv4;LivingRoom;_googlecast._tcp;local;chromecast.local;10.246.244.88;8009;\n"
    mdns_map = parse_avahi_browse(avahi_sample)
    assert mdns_map["10.246.244.88"]["hostname"] == "chromecast.local"
    assert classify_device_type(hostname="Johns-iPhone.local", vendor="Apple") == "phone"
    assert classify_device_type(hostname="LivingRoom-TV", vendor="LG Electronics") == "tv"
    assert classify_device_type(hostname="shellyplug-12", vendor="Espressif") == "iot"
    assert classify_device_type(hostname="workstation", vendor="Lenovo", ports=[{"port": 22}]) == "pc"
    assert classify_device_type(is_gateway=True) == "router"

    # Full scan (LAN + ARP) merges both sources
    monkeypatch.setattr(
        radar_app,
        "discover_lan_hosts",
        lambda cidr=None: {"ok": True, "scanned_cidr": "10.246.244.0/24", "devices": [{"ip": "10.246.244.60", "mac": "11:22:33:44:55:66", "iface": "wlp0s20f3", "state": "REACHABLE", "device_type": "pc"}]},
    )
    monkeypatch.setattr(
        radar_app,
        "run_arp_scan",
        lambda iface=None: {"ok": True, "iface": "wlp0s20f3", "devices": [{"ip": "10.246.244.61", "mac": "aa:bb:cc:dd:ee:01", "iface": "wlp0s20f3", "state": "REACHABLE", "vendor": "Roku", "device_type": "tv"}]},
    )
    full_resp = client.post("/api/network/full-scan", headers=hdr, json={})
    assert full_resp.status_code == 200
    full_json = full_resp.json()
    assert full_json["lan_ok"] is True
    assert full_json["arp_ok"] is True
    ips = {d["ip"]: d["device_type"] for d in full_json["devices"] if d.get("state") != "OFFLINE"}
    assert ips["10.246.244.60"] == "pc"
    assert ips["10.246.244.61"] == "tv"


def test_passive_lan_reconciliation_and_oui_merge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # Ping XML parser captures L3-only hosts even without MAC
    ping_xml = """<?xml version="1.0"?>
    <nmaprun>
      <host><status state="up"/><address addr="10.246.244.99" addrtype="ipv4"/><hostnames><hostname name="printer.lan" type="PTR"/></hostnames></host>
      <host><status state="down"/><address addr="10.246.244.100" addrtype="ipv4"/></host>
    </nmaprun>"""
    up_hosts = parse_nmap_ping_xml(ping_xml)
    assert len(up_hosts) == 1
    assert up_hosts[0]["ip"] == "10.246.244.99"
    assert up_hosts[0]["hostname"] == "printer.lan"

    # SSDP, IPv6 neighbor, and NetBIOS parsers
    ssdp = parse_ssdp_response("HTTP/1.1 200 OK\r\nSERVER: Roku/12.5 UPnP/1.0\r\nST: roku:ecp\r\n")
    assert ssdp["server"] == "Roku/12.5 UPnP/1.0"
    assert classify_device_type(ssdp_info=ssdp) == "tv"

    v6 = parse_ip6_neigh("fe80::1 dev wlp0s20f3 lladdr aa:bb:cc:dd:ee:ff REACHABLE\nfe80::2 dev wlp0s20f3 FAILED\n")
    assert v6 == {"aa:bb:cc:dd:ee:ff": ["fe80::1"]}

    q = build_nbstat_query(tx_id=0x1234)
    assert len(q) > 12
    # Construct a minimal valid NBSTAT answer with 1 name "FILESERVER     " (suffix 0x00, flags 0x0400)
    nb_resp = (
        b"\x12\x34\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00"
        + b"\xc0\x0c\x00\x21\x00\x01\x00\x00\x00\x00\x00\x13\x01"
        + b"FILESERVER     \x00\x04\x00"
    )
    assert parse_nbstat_response(nb_resp) == "FILESERVER"

    # Storage reconciliation: L3 placeholder upgraded when MAC arrives, missing host in scanned CIDR becomes OFFLINE
    st = RadarStorage(tmp_path / "recon.db")
    st.sync_lan_devices([{"ip": "10.246.244.70", "mac": "", "state": "REACHABLE", "hostname": "nas"}])
    devs = st.sync_lan_devices(
        [{"ip": "10.246.244.70", "mac": "aa:bb:cc:11:22:33", "state": "REACHABLE", "vendor": "Synology"}],
        scanned_cidrs=["10.246.244.0/24"],
    )
    assert len([d for d in devs if d["ip"] == "10.246.244.70"]) == 1
    assert devs[0]["mac"] == "aa:bb:cc:11:22:33"

    # Second sweep without .70 inside 10.246.244.0/24 marks .70 OFFLINE, while .1 outside CIDR stays REACHABLE
    st.sync_lan_devices([{"ip": "10.244.0.1", "mac": "00:11:22:33:44:55", "state": "REACHABLE", "is_gateway": True}])
    devs2 = st.sync_lan_devices(
        [{"ip": "10.246.244.80", "mac": "aa:bb:cc:44:55:66", "state": "REACHABLE"}],
        scanned_cidrs=["10.246.244.0/24"],
    )
    state_by_ip = {d["ip"]: d["state"] for d in devs2}
    assert state_by_ip["10.246.244.70"] == "OFFLINE"
    assert state_by_ip["10.246.244.80"] == "REACHABLE"
    assert state_by_ip["10.244.0.1"] == "REACHABLE"

    # /api/network/probe-live endpoint
    import backend.app as radar_app

    monkeypatch.setattr(radar_app, "storage", st)
    monkeypatch.setattr(
        radar_app,
        "quick_probe_lan_host",
        lambda ip: {"ok": True, "ip": ip, "ports": [{"port": 22, "proto": "tcp", "state": "open", "service": "ssh"}], "raw_summary": "22/tcp(ssh)"},
    )
    client = TestClient(radar_app.app, client=("127.0.0.1", 50000))
    hdr = {"X-Radar-Token": settings.api_token}
    probe_resp = client.post("/api/network/probe-live", headers=hdr, json={"ips": ["10.246.244.80"]})
    assert probe_resp.status_code == 200
    assert probe_resp.json()["probed"] == 1
    assert st.get_host_scan("10.246.244.80")["raw_summary"] == "22/tcp(ssh)"


def test_alerts_persistence_pruning_leases_and_history(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    st = RadarStorage(tmp_path / "alerts.db")

    # 1. Gateway MAC change + new device alerts (with randomized MAC filtering)
    st.sync_lan_devices([{"ip": "10.0.0.1", "mac": "00:11:22:33:44:55", "state": "REACHABLE", "is_gateway": True}])
    alerts_out = []
    st.sync_lan_devices(
        [
            {"ip": "10.0.0.1", "mac": "00:aa:bb:cc:dd:ee", "state": "REACHABLE", "is_gateway": True},
            {"ip": "10.0.0.50", "mac": "02:aa:bb:cc:dd:ee", "state": "REACHABLE"},  # randomized MAC -> ignored
            {"ip": "10.0.0.51", "mac": "f4:bd:9e:11:22:33", "state": "REACHABLE", "vendor": "Cisco"},
        ],
        emit_alerts=True,
        ignore_random_mac=True,
        new_alerts_out=alerts_out,
    )
    cats = {a["category"] for a in alerts_out}
    assert "gateway_mac_change" in cats
    assert "new_lan_device" in cats
    assert not any("10.0.0.50" in a["subject"] for a in alerts_out)

    # Deduplication & acknowledgment
    assert st.record_security_alert(source="host", severity="high", category="proc_tmp", subject="x:1", details="d", dedupe_seconds=900) is not None
    assert st.record_security_alert(source="host", severity="high", category="proc_tmp", subject="x:1", details="d", dedupe_seconds=900) is None
    all_alerts = st.list_security_alerts()
    assert len(all_alerts) >= 3
    assert st.ack_security_alert(all_alerts[0]["id"]) == 1
    assert st.ack_security_alert(None) >= 1

    # 2. Pruning stale offline entries preserves trusted & gateway
    st.sync_lan_devices(
        [
            {"ip": "10.0.0.60", "mac": "00:22:72:aa:bb:01", "state": "OFFLINE"},
            {"ip": "10.0.0.61", "mac": "00:22:72:aa:bb:02", "state": "OFFLINE"},
        ]
    )
    st.set_lan_device_meta("10.0.0.61", "00:22:72:aa:bb:02", trusted=True)
    with st._connect() as conn:
        conn.execute("UPDATE lan_devices SET last_seen = 1.0 WHERE ip IN ('10.0.0.60', '10.0.0.61')")
    removed = st.prune_lan_devices(max_age_hours=24.0, keep_trusted=True)
    assert removed == 1
    remaining_ips = {d["ip"] for d in st.sync_lan_devices([])}
    assert "10.0.0.60" not in remaining_ips
    assert "10.0.0.61" in remaining_ips
    assert "10.0.0.1" in remaining_ips

    # 3. Router DHCP lease & ethers parsers
    leases = parse_dnsmasq_leases("1700000000 aa:bb:cc:11:22:33 10.0.0.77 livingroom-tv *\n1700000000 11:22:33:44:55:66 10.0.0.78 * *\n")
    assert leases["10.0.0.77"] == "livingroom-tv"
    assert leases["aa:bb:cc:11:22:33"] == "livingroom-tv"
    assert "10.0.0.78" not in leases
    assert parse_ethers("AA:BB:CC:11:22:33 nas-box\n")["aa:bb:cc:11:22:33"] == "nas-box"
    assert parse_router_lease_payload('{"leases":[{"ip":"10.0.0.88","mac":"00:11:22:33:44:99","hostname":"proxmox"}]}')["10.0.0.88"] == "proxmox"

    # 4. Webhook payload formatting + Telemetry ring buffer
    discord_p = build_webhook_payload("https://discord.com/api/webhooks/1/abc", {"severity": "critical", "category": "gateway_mac_change", "subject": "10.0.0.1", "details": "spoof"})
    assert "content" in discord_p and "RADAR CRITICAL" in discord_p["content"]
    slack_p = build_webhook_payload("https://hooks.slack.com/services/T/B/X", {"severity": "high", "category": "proc_deleted_binary", "subject": "evil:99", "details": "deleted"})
    assert "text" in slack_p
    hist = record_telemetry_point({"cpu": {"total_percent": 12.5}, "memory": {"percent": 45.0}, "network_io": {"rx_bps": 1024, "tx_bps": 512}}, None)
    assert len(hist) >= 1 and hist[-1]["cpu"] == 12.5

    # 5. API routes: policy persistence, alerts, prune-lan, snapshot history
    import backend.app as radar_app

    monkeypatch.setattr(radar_app, "storage", st)
    client = TestClient(radar_app.app, client=("127.0.0.1", 50000))
    hdr = {"X-Radar-Token": settings.api_token}

    prev_bg = settings.bg_scan_enabled
    prev_wh = settings.webhook_url
    try:
        pol_resp = client.post(
            "/api/threats/policy",
            headers=hdr,
            json={"bg_scan_enabled": False, "bg_scan_interval": 45, "webhook_url": "https://ntfy.sh/radar-test"},
        )
        assert pol_resp.status_code == 200
        assert pol_resp.json()["bg_scan_interval"] == 45
        persisted = st.get_persisted_settings()
        assert persisted["bg_scan_enabled"] is False
        assert persisted["bg_scan_interval"] == 45
        assert persisted["webhook_url"] == "https://ntfy.sh/radar-test"

        alerts_resp = client.get("/api/alerts", headers=hdr)
        assert alerts_resp.status_code == 200
        assert "alerts" in alerts_resp.json()

        prune_resp = client.post("/api/network/prune-lan", headers=hdr, json={"max_age_hours": 24, "keep_trusted": True})
        assert prune_resp.status_code == 200
        assert prune_resp.json()["ok"] is True

        snap_resp = client.get("/api/system/snapshot", headers=hdr)
        assert snap_resp.status_code == 200
        snap_json = snap_resp.json()
        assert "history" in snap_json and len(snap_json["history"]) >= 1
        assert "alerts" in snap_json
    finally:
        settings.bg_scan_enabled = prev_bg
        settings.webhook_url = prev_wh


def test_threat_explainer_and_api_enrichment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from backend.security.explainer import (
        explain_actor,
        explain_alert,
        explain_docker_container,
        explain_honeypot_hit,
        explain_process_anomaly,
        explain_socket_anomaly,
        explain_threat_event,
        list_threat_guide,
    )

    guide = list_threat_guide()
    assert len(guide) >= 15
    assert any(item["key"] == "sqli_probe" for item in guide)

    ev_exp = explain_threat_event(
        {
            "ip": "203.0.113.55",
            "method": "GET",
            "path": "/search?q=UNION SELECT 1",
            "user_agent": "sqlmap/1.7",
            "category": "sqli_probe",
            "raw_sample": "UNION SELECT 1",
            "details": "Matched SQLi",
        }
    )
    assert ev_exp["key"] == "sqli_probe"
    assert "SQL Injection" in ev_exp["title"]
    assert len(ev_exp["next_steps"]) >= 1

    al_exp = explain_alert({"category": "gateway_mac_change", "subject": "10.0.0.1", "details": "MAC changed"})
    assert al_exp["key"] == "gateway_mac_change"
    assert "ARP Spoofing" in al_exp["title"]

    hp_exp = explain_honeypot_hit({"ip": "203.0.113.55", "lure_hit": "fake_env_secrets", "method": "GET", "path": "/jail/.env"})
    assert hp_exp["key"] == "fake_env_secrets"

    proc_exp = explain_process_anomaly({"pid": 999, "name": "sh", "parent_name": "nginx", "flags": ["suspicious_spawn"], "cmdline": "sh -c id"})
    assert proc_exp["key"] == "proc_suspicious_spawn"

    dk_exp = explain_docker_container({"name": "web", "security_flags": ["privileged"]})
    assert dk_exp["key"] == "docker_privileged"
    assert explain_docker_container({"name": "clean", "security_flags": []}) == {}

    sock_exp = explain_socket_anomaly({"process": "nc", "peer_ip": "198.51.100.7", "peer_port": 4444, "anomaly": "unusual_port:4444"})
    assert sock_exp["key"] == "unusual_outbound_port"
    assert "4444" in sock_exp["why_flagged"]

    fallback_exp = explain_alert({"category": "custom_unknown_rule", "subject": "host", "details": "something odd"})
    assert fallback_exp["key"] == "custom_unknown_rule"
    assert fallback_exp["why_flagged"] == "something odd"

    st = RadarStorage(tmp_path / "explainer.db")
    det = ThreatDetector(st)
    res = det.evaluate_http_event(
        ip="203.0.113.77",
        site="demo",
        method="GET",
        path="/internal-admin-backup",
        user_agent="nuclei",
        status_code=404,
        canary_triggered=True,
    )
    assert res["flagged"] is True
    assert res["findings"][0]["explanation"]["key"] == "canary_tripwire"
    st.record_honeypot_hit(
        ip="203.0.113.77",
        site="demo",
        method="GET",
        path="/jail/.env",
        query="",
        headers={"user-agent": "nuclei"},
        body_sample="",
        lure_hit="fake_env_secrets",
    )
    st.record_security_alert(source="host", severity="high", category="proc_tmp_execution", subject="evil:123", details="/tmp/evil")

    import backend.app as radar_app

    monkeypatch.setattr(radar_app, "storage", st)
    monkeypatch.setattr(radar_app, "detector", det)
    client = TestClient(radar_app.app, client=("127.0.0.1", 50000))
    hdr = {"X-Radar-Token": settings.api_token}

    guide_resp = client.get("/api/threats/guide", headers=hdr)
    assert guide_resp.status_code == 200
    assert len(guide_resp.json()["guide"]) == len(guide)

    ov_resp = client.get("/api/threats/overview", headers=hdr)
    assert ov_resp.status_code == 200
    ov = ov_resp.json()
    assert ov["events"][0]["explanation"]["key"] in ("canary_tripwire", "scanner_ua")
    assert ov["actors"][0]["explanation"]["key"] == "actor_summary"
    assert ov["honeypot_logs"][0]["explanation"]["key"] == "fake_env_secrets"
    assert ov["alerts"][0]["explanation"]["key"] == "proc_tmp_execution"

    actor_exp_resp = client.get("/api/threats/explain/actor/203.0.113.77", headers=hdr)
    assert actor_exp_resp.status_code == 200
    assert actor_exp_resp.json()["explanation"]["key"] == "actor_summary"

    missing_actor_resp = client.get("/api/threats/explain/actor/203.0.113.250", headers=hdr)
    assert missing_actor_resp.status_code == 404


def test_fingerprint_payload_decoder_and_oss_tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from backend.collectors.fingerprint import (
        build_device_profile,
        explain_protocol,
        fetch_ssdp_device_info,
        parse_ssdp_device_xml,
    )
    from backend.collectors.oss_tools import get_oss_tools_status, parse_suricata_eve_line, parse_trivy_json
    from backend.security.payload_decoder import analyze_payload, build_actor_storyline, fingerprint_http_client

    # 1. Protocol & Device Profile
    mqtt_info = explain_protocol(1883, "mqtt")
    assert "MQTT" in mqtt_info["protocol"]
    assert mqtt_info["risk"] == "medium"

    ssdp_xml = """<?xml version="1.0"?>
    <root><device><friendlyName>Living Room TV</friendlyName><manufacturer>LG</manufacturer><modelName>OLED65C3</modelName></device></root>"""
    parsed_ssdp = parse_ssdp_device_xml(ssdp_xml)
    assert parsed_ssdp["manufacturer"] == "LG"
    assert parsed_ssdp["modelName"] == "OLED65C3"
    # SSRF guard refuses public URLs
    assert fetch_ssdp_device_info("http://8.8.8.8/desc.xml") == {}

    profile = build_device_profile(
        ip="192.168.1.50",
        device_row={"ip": "192.168.1.50", "vendor": "LG Electronics", "device_type": "tv"},
        scan_row={"ports": [{"port": 8009, "service": "cast", "product": "Google Cast", "version": "1.0"}], "os_guess": "Linux 5.x"},
        ssdp_info=parsed_ssdp,
    )
    assert "LG OLED65C3" in " ".join(profile["software_detected"])
    assert any("Google Cast" in l["protocol"] for l in profile["languages_spoken"])

    # 2. Payload Deobfuscator & Client Fingerprinter
    # Base64 of "UNION SELECT password FROM users"
    pa = analyze_payload("%55%4E%49%4F%4E%20%53%45%4C%45%43%54%20password%20FROM%20users--")
    assert pa["was_obfuscated"] is True
    assert "url_decode" in pa["layers"]
    assert any(t["token"] == "UNION SELECT" for t in pa["tokens"])

    spoof_fp = fingerprint_http_client(user_agent="Mozilla/5.0 Chrome/122.0", headers={"host": "example.com"})
    assert spoof_fp["spoofed_ua_suspected"] is True

    # 3. OSS Tools: Status, Trivy JSON, Suricata EVE JSON
    tools = get_oss_tools_status()
    assert any(t["name"] == "nmap" for t in tools)
    assert any(t["name"] == "trivy" for t in tools)

    trivy_res = parse_trivy_json(
        '{"ArtifactName":"nginx:latest","Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2024-0001","PkgName":"openssl","InstalledVersion":"3.0.1","FixedVersion":"3.0.2","Severity":"HIGH","Title":"Test Vuln"}]}]}'
    )
    assert trivy_res["ok"] is True
    assert trivy_res["counts"]["HIGH"] == 1
    assert trivy_res["top_cves"][0]["id"] == "CVE-2024-0001"

    eve_alert = parse_suricata_eve_line(
        '{"event_type":"alert","src_ip":"203.0.113.99","dest_ip":"10.0.0.5","alert":{"severity":1,"signature":"ET EXPLOIT Log4j","category":"Attempted User Privilege Gain"}}'
    )
    assert eve_alert is not None and eve_alert["kind"] == "alert" and eve_alert["severity"] == "critical"

    # 4. API endpoints for tools, EVE ingest, device profile, and storyline
    st = RadarStorage(tmp_path / "oss.db")
    det = ThreatDetector(st)
    det.evaluate_http_event(
        ip="203.0.113.88",
        site="shop",
        method="GET",
        path="/search?q=UNION SELECT 1",
        user_agent="sqlmap/1.7",
        status_code=400,
    )
    st.save_host_scan(
        ip="192.168.1.50",
        ports=[{"port": 1883, "proto": "tcp", "state": "open", "service": "mqtt", "product": "Mosquitto", "version": "2.0"}],
        raw_summary="1883/tcp(mqtt)",
        os_guess="Linux",
    )

    import backend.app as radar_app

    monkeypatch.setattr(radar_app, "storage", st)
    monkeypatch.setattr(radar_app, "detector", det)
    client = TestClient(radar_app.app, client=("127.0.0.1", 50000))
    hdr = {"X-Radar-Token": settings.api_token}

    tools_resp = client.get("/api/tools/status", headers=hdr)
    assert tools_resp.status_code == 200
    assert len(tools_resp.json()["tools"]) >= 10

    eve_resp = client.post(
        "/api/tools/ingest-eve",
        headers=hdr,
        json={"lines": ['{"event_type":"alert","src_ip":"203.0.113.99","dest_ip":"10.0.0.5","alert":{"severity":2,"signature":"ET SCAN Nmap","category":"Recon"}}']},
    )
    assert eve_resp.status_code == 200
    assert eve_resp.json()["alerts_created"] == 1

    prof_resp = client.get("/api/network/device-profile/192.168.1.50?probe=false", headers=hdr)
    assert prof_resp.status_code == 200
    assert any("Mosquitto" in s for s in prof_resp.json()["software_detected"])
    assert any("MQTT" in l["protocol"] for l in prof_resp.json()["languages_spoken"])

    story_resp = client.get("/api/threats/storyline/203.0.113.88", headers=hdr)
    assert story_resp.status_code == 200
    assert len(story_resp.json()["steps"]) >= 1

    # 5. Library catalog, actionable explanation steps, yara-python detection, and discovery sweep
    lib_resp = client.get("/api/library", headers=hdr)
    assert lib_resp.status_code == 200
    lib_json = lib_resp.json()
    assert len(lib_json["services"]) >= 8
    assert len(lib_json["protocols"]) >= 15
    assert len(lib_json["tools"]) >= 10
    assert len(lib_json["threats"]) >= 15
    assert any(t["name"] == "yara" and t["available"] is True for t in lib_json["tools"])

    ov2 = client.get("/api/threats/overview", headers=hdr).json()
    assert any(a["action"] == "storyline" for a in ov2["events"][0]["explanation"]["actions"])

    monkeypatch.setattr(radar_app, "collect_mdns_cache", lambda force=False: {"192.168.1.50": {"hostname": "tv.local", "services": ["_googlecast._tcp"]}})
    monkeypatch.setattr(radar_app, "discover_ssdp_devices", lambda timeout=1.2, force=False: {"192.168.1.50": {"server": "LG/1.0"}})
    disc_resp = client.post("/api/network/discovery-sweep", headers=hdr)
    assert disc_resp.status_code == 200
    assert disc_resp.json()["mdns_count"] == 1
    assert disc_resp.json()["ssdp_count"] == 1

    prof_all_resp = client.post("/api/network/profile-all", headers=hdr)
    assert prof_all_resp.status_code == 200
    assert prof_all_resp.json()["ok"] is True


# ---------------- Device Lab (scan_lab) ----------------

_LAB_XML = """<?xml version="1.0"?>
<nmaprun><host><status state="up" reason="arp-response"/>
<address addr="192.168.1.20" addrtype="ipv4"/>
<address addr="f0:18:98:8a:16:d5" addrtype="mac" vendor="Apple"/>
<hostnames><hostname name="tv.lan"/></hostnames>
<ports><extraports state="closed" count="97"/>
<port protocol="tcp" portid="23"><state state="open" reason="syn-ack"/><service name="telnet"/></port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http" product="lighttpd" version="1.4"/>
<script id="http-title" output="Living Room TV"/></port>
<port protocol="tcp" portid="81"><state state="filtered" reason="no-response"/></port>
</ports>
<os><osmatch name="Linux 4.15" accuracy="96"><osclass vendor="Linux" osfamily="Linux" osgen="4.X" type="general purpose"/></osmatch></os>
<times srtt="2500" rttvar="100" to="100000"/>
</host></nmaprun>"""


def test_lab_parse_and_findings():
    from backend.collectors.scan_lab import build_findings, parse_lab_nmap_xml

    parsed = parse_lab_nmap_xml(_LAB_XML)
    assert parsed["status"] == "up"
    assert parsed["latency_ms"] == 2.5
    assert parsed["closed_count"] == 97 and parsed["filtered_count"] == 1
    assert [p["port"] for p in parsed["ports"]] == [23, 80]
    assert parsed["ports"][1]["scripts"][0]["output"] == "Living Room TV"
    assert parsed["os_matches"][0]["accuracy"] == 96

    built = build_findings("services", parsed, "192.168.1.20")
    titles = " ".join(f["title"] for f in built["findings"])
    assert "ONLINE" in titles and "2 open port" in titles and "Port 23/tcp" in titles
    assert "OS guess: Linux 4.15" in titles and "http-title on 80" in titles
    telnet = built["ports"][0]
    assert "plain text" in telnet["guidance"]


def test_lab_profiles_and_targets(monkeypatch):
    from backend.collectors import scan_lab

    monkeypatch.setattr(scan_lab, "raw_privilege_status", lambda: {"raw_ok": False, "is_root": False, "nmap_raw_caps": False, "enable_hint": "x", "explanation": "y", "nmap": True})
    res = scan_lab.run_lab_scan("os", "192.168.1.20")
    assert res["ok"] is False and res["needs_privilege"] is True
    assert scan_lab.run_lab_scan("quick", "8.8.8.8; rm -rf /")["ok"] is False
    assert scan_lab.run_lab_scan("nope", "192.168.1.1")["ok"] is False
    # ICMP echo flag is dropped when unprivileged
    assert "-PE" not in scan_lab.build_command_preview("ping", "10.0.0.1", {"raw_ok": False})


def test_lab_explain_device_and_mac():
    from backend.collectors.scan_lab import describe_mac, explain_device

    assert "RANDOMIZED" in describe_mac("2a:31:36:5e:57:3f")
    assert "Docker" in describe_mac("02:42:ac:19:00:03")
    exp = explain_device({"role": "lan", "ip": "10.0.0.9", "device_type": "phone", "state": "STALE", "mac": "2a:31:36:5e:57:3f"})
    assert exp["summary"] and exp["state_meaning"]
    assert "names" in exp["suggested_scans"] and "quick" in exp["suggested_scans"]


def test_gateway_extra_cidrs_for_large_subnet():
    from backend.collectors.topology import gateway_extra_cidrs

    ctx = {"gateways": [{"ip": "10.244.0.1", "iface": "wlan0"}]}
    assert gateway_extra_cidrs(ctx, "10.246.244.0/24") == ["10.244.0.0/24"]
    ctx2 = {"gateways": [{"ip": "192.168.1.1", "iface": "wlan0"}]}
    assert gateway_extra_cidrs(ctx2, "192.168.1.0/24") == []


def test_autolab_runs_all_profiles_and_skips_dead_hosts():
    import asyncio

    from backend.collectors.autolab import AutoLab

    calls = []

    async def fake_exec(profile, ip):
        calls.append((ip, profile))
        if profile == "ping":
            return {"ok": True, "status": "down" if ip == "10.0.0.3" else "up"}
        return {"ok": True, "ports": [{"port": 80}] if profile == "quick" else []}

    targets = [{"ip": "10.0.0.2", "state": "REACHABLE"}, {"ip": "10.0.0.3", "state": "STALE"}, {"ip": "10.0.0.4", "state": "OFFLINE"}]
    locked = {"os", "udp"}
    al = AutoLab(
        fake_exec,
        lambda: targets,
        lambda ip, age: {"names"} if ip == "10.0.0.2" else set(),
        lambda p: (p not in locked, "needs raw-socket permission" if p in locked else ""),
    )

    async def go():
        res = al.start(concurrency=2)
        assert res["ok"] and res["status"]["total"] == 2  # offline excluded by default
        assert set(res["status"]["skipped_profiles"]) == locked
        assert not al.start()["ok"]  # can't double-start
        await al._task

    asyncio.run(go())
    st = al.snapshot()
    live = [p for ip, p in calls if ip == "10.0.0.2"]
    assert live == ["ping", "quick", "services", "scripts", "full_tcp", "traceroute"]  # names fresh, os/udp locked
    dead = [p for ip, p in calls if ip == "10.0.0.3"]
    assert dead == ["names", "ping"]  # port scans skipped once ping says down
    assert st["devices"]["10.0.0.2"]["state"] == "done" and st["devices"]["10.0.0.2"]["open_ports"] == 1
    assert st["devices"]["10.0.0.3"]["state"] == "offline"
    assert st["done"] == 2 and st["message"] == "finished"


def test_sentry_probe_then_scan_detection():
    import asyncio

    from backend.security.sentry import HostSentry

    seen = []

    async def on_det(d):
        seen.append(d)

    s = HostSentry(on_det)

    async def go():
        await s.record_decoy_hit("10.0.0.50", 3389, "rdp", b"\x03\x00")
        await s.record_decoy_hit("10.0.0.50", 3389, "rdp")  # deduped
        await s.record_decoy_hit("10.0.0.50", 5900, "vnc")
        await s.record_decoy_hit("10.0.0.50", 2222, "ssh-alt", b"SSH-2.0-Go\r\n")  # 3rd distinct port -> scan

    asyncio.run(go())
    cats = [d["category"] for d in seen]
    assert cats == ["port_probe", "port_probe", "port_scan"]
    assert "3389" in seen[-1]["details"] and seen[-1]["severity"] == "high"
    assert s.status()["counters"]["scans"] == 1


def test_sentry_real_socket_ignores_self(monkeypatch):
    import asyncio
    import socket as _s

    from backend.security import sentry as sentry_mod

    with _s.socket() as tmp:
        tmp.bind(("127.0.0.1", 0))
        free_port = tmp.getsockname()[1]
    monkeypatch.setattr(sentry_mod, "DECOY_PORTS", {free_port: ("test", b"hello\r\n")})
    seen = []

    async def on_det(d):
        seen.append(d)

    async def go():
        s = sentry_mod.HostSentry(on_det)
        await s.start()
        assert [d["port"] for d in s.status()["decoys_listening"]] == [free_port]
        r, w = await asyncio.open_connection("127.0.0.1", free_port)
        w.write(b"probe")
        await w.drain()
        await asyncio.sleep(0.2)
        w.close()
        await s.stop()
        return s

    s = asyncio.run(go())
    assert seen == [] and s.counters["ignored_self"] == 1  # loopback is never treated as an attacker


def test_sentry_api_selftest_and_clear_feed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import backend.app as radar_app

    test_storage = RadarStorage(tmp_path / "sentry.db")
    monkeypatch.setattr(radar_app, "storage", test_storage)
    monkeypatch.setattr(radar_app, "detector", ThreatDetector(test_storage))
    monkeypatch.setattr(radar_app, "containment", ContainmentManager(test_storage))
    monkeypatch.setattr(radar_app, "_desktop_notify", lambda *a, **k: None)
    radar_app.sentry.clear_recent()
    client = TestClient(radar_app.app, client=("127.0.0.1", 50000))
    hdr = {"X-Radar-Token": settings.api_token}

    res = client.post("/api/sentry/test", headers=hdr).json()
    assert res["ok"] and res["actor"]["score"] >= 45
    alerts = client.get("/api/alerts", headers=hdr).json()
    assert any(a["category"] == "port_scan" for a in (alerts.get("alerts") if isinstance(alerts, dict) else alerts))
    assert client.get("/api/sentry/status", headers=hdr).status_code == 200

    # a "real" actor that must survive clearing simulated data
    test_storage.record_threat_event(ip="10.9.9.9", site="this-host", method="TCP", path=":3389", status_code=0,
                                     user_agent="", category="port_probe", severity="medium", score_delta=25)
    out = client.post("/api/threats/clear", headers=hdr, json={"scope": "simulated"}).json()
    assert out["ok"] and out["deleted"]["actors"] == 1
    ips = {a["ip"] for a in test_storage.list_actors(50)}
    assert ips == {"10.9.9.9"}
    out = client.post("/api/threats/clear", headers=hdr, json={"scope": "all"}).json()
    assert test_storage.list_actors(50) == []
    assert client.post("/api/threats/clear", headers=hdr, json={"scope": "bogus"}).status_code == 422


def test_host_guard_auth_fim_and_drift(tmp_path: Path):
    from backend.security.host_guard import (
        compute_fim_hashes,
        diff_baselines,
        diff_fim_hashes,
        parse_auth_log_lines,
    )

    auth = parse_auth_log_lines([
        "Dec 08 12:00:01 host sshd[101]: Failed password for invalid user admin from 198.51.100.44 port 55221 ssh2",
        "Dec 08 12:00:03 host sshd[102]: Failed password for root from 198.51.100.44 port 55222 ssh2",
        "Dec 08 12:00:05 host sudo[200]: alice : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash",
    ])
    assert auth["total_ssh_failures"] == 2
    assert auth["failed_ssh_ips"][0]["ip"] == "198.51.100.44"
    assert len(auth["sudo_failures"]) == 1

    f1 = tmp_path / "passwd"
    f1.write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")
    base_fim = compute_fim_hashes([str(f1)])
    f1.write_text("root:x:0:0:root:/root:/bin/bash\nhacker:x:0:0::/:/bin/sh\n", encoding="utf-8")
    cur_fim = compute_fim_hashes([str(f1)])
    fim_diff = diff_fim_hashes(base_fim, cur_fim)
    assert fim_diff["has_changes"] is True
    assert fim_diff["modified"][0]["path"] == str(f1)

    drift = diff_baselines(
        {"listening_ports": ["tcp:127.0.0.1:8765"], "systemd_services": ["ssh.service"], "authorized_keys": {"/root/.ssh/authorized_keys": "aaa"}},
        {"listening_ports": ["tcp:127.0.0.1:8765", "tcp:0.0.0.0:4444"], "systemd_services": ["ssh.service", "rogue.service"], "authorized_keys": {"/root/.ssh/authorized_keys": "bbb"}},
    )
    assert drift["has_drift"] is True
    assert "tcp:0.0.0.0:4444" in drift["added_ports"]
    assert "rogue.service" in drift["added_services"]
    assert "/root/.ssh/authorized_keys" in drift["changed_authorized_keys"]


def test_net_intel_dns_and_lan_arp_port_drift(tmp_path: Path):
    from backend.collectors.net_intel import parse_dns_log_lines

    dns = parse_dns_log_lines([
        "Dec  8 12:01:00 dnsmasq[1]: query[A] github.com from 192.168.1.50",
        "Dec  8 12:01:01 dnsmasq[1]: query[A] xk9q2m8z7p4w1v6r3t5y.tk from 192.168.1.50",
        '{"QH":"xn--pple-43d.com","IP":"192.168.1.51","QT":"A"}',
    ])
    assert dns["total_queries"] == 3
    assert len(dns["suspicious_queries"]) == 2

    st = RadarStorage(tmp_path / "lan_drift.db")
    alerts1 = []
    st.sync_lan_devices(
        [{"ip": "192.168.1.25", "mac": "aa:bb:cc:dd:ee:01", "iface": "eth0", "state": "REACHABLE"}],
        emit_alerts=True,
        new_alerts_out=alerts1,
    )
    alerts2 = []
    st.sync_lan_devices(
        [{"ip": "192.168.1.25", "mac": "aa:bb:cc:dd:ee:99", "iface": "eth0", "state": "REACHABLE"}],
        emit_alerts=True,
        new_alerts_out=alerts2,
    )
    assert any(a["category"] == "ip_mac_change" for a in alerts2)

    st.save_host_scan(ip="192.168.1.25", ports=[{"port": 22, "proto": "tcp"}])
    st.save_host_scan(ip="192.168.1.25", ports=[{"port": 22, "proto": "tcp"}, {"port": 3389, "proto": "tcp"}])
    all_alerts = st.list_security_alerts(limit=20)
    assert any(a["category"] == "host_port_drift" for a in all_alerts)


def test_forensics_yara_sensors_and_bundle_export(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import backend.security.forensics as forensics
    from sensors.apache_tailer import parse_apache_line
    from sensors.caddy_tailer import parse_caddy_json_line

    caddy_ev = parse_caddy_json_line(
        '{"request":{"remote_ip":"203.0.113.10","method":"GET","uri":"/wp-login.php?a=1","headers":{"User-Agent":["nuclei"]}},"status":404}'
    )
    assert caddy_ev and caddy_ev["peer_ip"] == "203.0.113.10" and caddy_ev["path"] == "/wp-login.php"

    apache_ev = parse_apache_line(
        '198.51.100.7 - - [08/Dec/2026:12:00:00 +0000] "POST /xmlrpc.php HTTP/1.1" 403 512 "-" "sqlmap/1.8"'
    )
    assert apache_ev and apache_ev["peer_ip"] == "198.51.100.7" and apache_ev["status_code"] == 403

    monkeypatch.setattr(forensics, "YARA_RULES_DIR", tmp_path / "yara_rules")
    save_res = forensics.save_yara_rule(
        "test_rule",
        'rule test_eval { strings: $a = "eval(base64_decode" condition: $a }',
    )
    assert save_res["ok"] is True
    test_res = forensics.test_yara_rule("<?php eval(base64_decode($_POST[0])); ?>")
    assert test_res["ok"] and any(m["rule"] == "test_eval" for m in test_res["matches"])
    assert forensics.delete_yara_rule("test_rule")["ok"] is True

    zbytes = forensics.build_incident_bundle_zip(
        "203.0.113.10",
        {"ip": "203.0.113.10", "score": 80, "status": "jailed"},
        [{"ts": 1.0, "category": "sqli", "path": "/?id=1 UNION SELECT 1", "raw_sample": "UNION SELECT"}],
        [],
        {"ip": "203.0.113.10"},
        {"summary": "test"},
    )
    import io, zipfile
    with zipfile.ZipFile(io.BytesIO(zbytes), "r") as zf:
        names = set(zf.namelist())
        assert {"README.txt", "actor.json", "threat_events.json", "decoded_payloads.json", "abuse_report.json"}.issubset(names)


def test_extended_api_endpoints_and_frontend_dom_ids(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import backend.app as radar_app
    import backend.security.forensics as forensics

    test_storage = RadarStorage(tmp_path / "ext.db")
    monkeypatch.setattr(radar_app, "storage", test_storage)
    monkeypatch.setattr(radar_app, "detector", ThreatDetector(test_storage))
    monkeypatch.setattr(radar_app, "containment", ContainmentManager(test_storage))
    monkeypatch.setattr(forensics, "YARA_RULES_DIR", tmp_path / "yara_rules")

    client = TestClient(radar_app.app, client=("127.0.0.1", 50000))
    hdr = {"X-Radar-Token": settings.api_token}

    assert client.get("/api/host/auth-logs", headers=hdr).status_code == 200
    assert client.post("/api/host/fim/baseline", headers=hdr, json={}).json()["ok"] is True
    assert client.get("/api/host/fim", headers=hdr).json()["has_baseline"] is True
    assert client.post("/api/host/drift/baseline", headers=hdr).json()["ok"] is True
    assert client.get("/api/host/drift", headers=hdr).json()["has_baseline"] is True
    assert client.get("/api/network/dns", headers=hdr).status_code == 200

    assert client.get("/api/yara/rules", headers=hdr).status_code == 200
    assert client.post("/api/yara/test", headers=hdr, json={"sample_text": "UNION SELECT 1"}).json()["ok"] is True

    test_storage.record_threat_event(
        ip="203.0.113.77", site="web", method="GET", path="/.env", status_code=404,
        user_agent="nuclei", category="canary_probe", severity="high", score_delta=50,
    )
    exp = client.get("/api/threats/export/203.0.113.77", headers=hdr)
    assert exp.status_code == 200 and exp.headers["content-type"] == "application/zip"

    dig = client.get("/api/alerts/digest?hours=24", headers=hdr).json()
    assert dig["events_count"] >= 1 and "RADAR 24h Security Digest" in dig["summary_text"]

    sp_in = client.post("/api/v1/spoke/ingest", headers=hdr, json={"node_id": "pi-01", "hostname": "pi", "cpu_pct": 12.5}).json()
    assert sp_in["ok"] is True
    sp_list = client.get("/api/v1/spoke/nodes", headers=hdr).json()
    assert any(n["node_id"] == "pi-01" and n["online"] for n in sp_list["nodes"])

    # Verify all new UI element IDs exist in index.html
    html = (Path(__file__).resolve().parent.parent / "frontend" / "index.html").read_text(encoding="utf-8")
    for elem_id in [
        "btn-host-auth", "btn-host-drift", "btn-host-drift-save", "btn-host-fim", "btn-host-fim-save",
        "btn-refresh-spokes", "btn-dns-refresh", "btn-tls-check", "tls-targets-input",
        "btn-yara-load", "btn-yara-save", "btn-yara-test", "yara-rule-name", "yara-rule-source",
        "yara-sample-input", "btn-digest-refresh", "btn-digest-send", "btn-export-bundle", "export-ip-input",
    ]:
        assert f'id="{elem_id}"' in html


def test_security_and_bug_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # 1. IPv4-mapped IPv6 normalization
    assert resolve_client_ip("::ffff:203.0.113.5") == "203.0.113.5"
    assert settings.is_allowlisted("::ffff:127.0.0.1") is True

    # 2. Caddy JSON parser preserves IPv6 and [IPv6]:port
    from sensors.caddy_tailer import parse_caddy_json_line

    c1 = parse_caddy_json_line('{"request":{"remote_ip":"2001:db8::1","method":"GET","uri":"/"},"status":200}')
    assert c1 is not None and c1["peer_ip"] == "2001:db8::1"
    c2 = parse_caddy_json_line('{"request":{"remote_ip":"[2001:db8::1]:54321","method":"GET","uri":"/"},"status":200}')
    assert c2 is not None and c2["peer_ip"] == "2001:db8::1"

    # 3. TLS target parser handles bracketed IPv6
    from backend.collectors.net_intel import _parse_target, collect_dns_activity

    assert _parse_target("[::1]:8443") == ("::1", 8443)
    assert _parse_target("[::1]") == ("::1", 443)

    # 4. DNS log_path traversal / arbitrary file read is rejected
    dns_res = collect_dns_activity(log_path="/etc/passwd")
    assert dns_res["total_queries"] == 0
    assert "rejected" in dns_res["source"]

    # 5. AutoLab.stop() when idle keeps message == "idle"
    from backend.collectors.autolab import AutoLab

    al = AutoLab(
        execute=lambda *a, **kw: None,
        list_targets=lambda: [],
        recent_ok_profiles=lambda ip, max_age_s: set(),
        profile_available=lambda p: (True, ""),
    )
    stop_res = al.stop()
    assert stop_res["ok"] is True
    assert stop_res["status"]["message"] == "idle"

    # 6. POST /api/threats/clear scope="simulated" clears simulated hits from Home Sentry
    import backend.app as radar_app

    test_storage = RadarStorage(tmp_path / "clear_sim.db")
    monkeypatch.setattr(radar_app, "storage", test_storage)
    monkeypatch.setattr(radar_app, "detector", ThreatDetector(test_storage))
    monkeypatch.setattr(radar_app, "containment", ContainmentManager(test_storage))
    radar_app.sentry.clear_recent()
    radar_app.sentry._hits.append({"ip": "198.51.100.77", "category": "port_probe", "simulated": True})
    radar_app.sentry._hits.append({"ip": "203.0.113.9", "category": "port_probe", "simulated": False})
    client = TestClient(radar_app.app, client=("127.0.0.1", 50000))
    hdr = {"X-Radar-Token": settings.api_token}
    clr = client.post("/api/threats/clear", headers=hdr, json={"scope": "simulated"})
    assert clr.status_code == 200
    recent = radar_app.sentry.status()["recent_hits"]
    assert all(not h.get("simulated") for h in recent)
    assert any(h["ip"] == "203.0.113.9" for h in recent)

    # 7. Importing sensors/radar_middleware.py standalone without backend on sys.path
    import subprocess
    import sys

    sensors_dir = str(Path(__file__).resolve().parent.parent / "sensors")
    proc = subprocess.run(
        [sys.executable, "-c", "import radar_middleware; assert hasattr(radar_middleware, 'RadarMiddleware')"],
        cwd=sensors_dir,
        env={"PATH": ""},
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
