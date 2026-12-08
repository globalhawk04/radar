# RADAR — System, Network & Active Web Defense Control Plane

RADAR is a single-launcher (`.sh`) local operations and security dashboard designed for Linux hosts and multi-site web stacks.

## Quick Start

```bash
./radar.sh
```

Options:
- `./radar.sh --port 8765` (default `127.0.0.1:8765`)
- `./radar.sh --no-browser` (headless / SSH tunnel mode)
- `./radar.sh --check` (run pytest verification suite)
- `./radar.sh --install-service` / `--uninstall-service` (manage user-level `systemd` service)

On first run, `./radar.sh` creates `.venv`, installs `requirements.txt`, generates `.radar_token` (`chmod 600`), and opens the authenticated dashboard in your browser.

---

## Capabilities Implemented (Phases 1–3)

### Phase 1: Host, GPU, Docker & Network Cockpit
- **System & GPU Telemetry**: CPU per-core load, load averages, RAM/Swap, disks, temperatures, net RX/TX throughput, and NVIDIA GPU utilization/VRAM/temps/power/compute PIDs (`nvidia-smi`).
- **Process & Thread Forensics**: Total threads, top processes, and anomaly alerts (`deleted_binary`, `tmp_execution` from `/tmp` or `/dev/shm`, `suspicious_spawn` such as web/DB workers spawning shells or `curl`/`wget`).
- **Docker & System Logs**: Running/stopped containers with CPU/RAM/Net I/O, security posture flags (`privileged`, `docker_sock_mounted`, `host_network`), container log streaming, and `journalctl` viewer.
- **Network & LAN Radar**: Listening port exposure audit (`0.0.0.0` vs `127.0.0.1`), active socket connections (flagging unusual outbound ports), `ip neigh` LAN device tracking, and safe `/24`-capped active LAN discovery (`nmap -sn`).

### Phase 2: Web Threat Engine & Website Bolt-Ons
- **Detection Rules**: Canary/tripwire paths (`/.env.production.bak`, `/internal-admin-backup`, `/api/v1/debug-keys`, etc.), scanner User-Agents (`sqlmap`, `nikto`, `nuclei`, `gobuster`, `ffuf`, etc.), sensitive recon paths, SQLi/XSS/SSRF/RCE/SSTI/traversal payloads, and 401/403/404 error-burst detection.
- **Header Spoofing Protection**: `X-Forwarded-For` / `X-Real-IP` are only honored when the peer IP belongs to `RADAR_TRUSTED_PROXY_CIDRS`.
- **Bolt-On Kit (`sensors/`)**:
  - `sensors/radar_middleware.py` for FastAPI/Starlette websites
  - `sensors/radar-express.js` for Node/Express websites
  - `sensors/nginx_tailer.py` for Nginx access log ingestion
  - `sensors/caddy_tailer.py` for Caddy JSON access log ingestion
  - `sensors/apache_tailer.py` for Apache combined/vhost access log ingestion
  - `sensors/radar_spoke.py` for lightweight multi-host hub/spoke telemetry reporting

### Phase 3: Containment, Deception Jail, Tarpit & Abuse Reporting
- **Honeypot Jail (`/jail/*`)**: Serves convincing decoy `.env` honey-tokens, fake admin portals, and fake API keys while recording every payload and login attempt into the **Honeypot Jail Session Replay**.
- **Async Tarpit (`/tarpit/*`)**: Streams slow fake directory trees to stall automated scanners without blocking worker threads.
- **Safe `nftables` Enforcement**: Starts in **DRY-RUN** mode by default. Uses a dedicated `inet radar_shield` table with TTL timeouts and strict allowlist guards (`127.0.0.0/8`, `::1/128`, plus any operator allowlist entries) to prevent self-lockout.
- **Threat-Intel & Abuse Reporting**: Enriches public IPs with reverse DNS, RDAP network/abuse contacts, and optional AbuseIPDB checks (`ABUSEIPDB_API_KEY`), generating ready-to-send abuse report packets and one-click `.zip` incident evidence bundles (`/api/threats/export/{ip}`).
- **YARA Rule Studio & Tester**: Compile, save, and test custom `.yar` rules against decoded attack payloads (`yara-python`).
- **Home Sentry**: Always-on decoy port tripwires and inbound connection watcher.
- **Security Digest**: 24h summary of threat events, containment actions, alerts, and new LAN devices, with one-click webhook delivery.

### Phase 4: Host Guard, LAN Intelligence & Multi-Host
- **Host Guard**: SSH / `sudo` auth log watcher, Baseline Drift Detection (listening ports, `systemd` services, cron entries, Docker posture, `~/.ssh/authorized_keys`), and File Integrity Monitoring (FIM) with SHA-256 hashing.
- **LAN Intelligence**: Non-gateway IP→MAC change (ARP spoof) alerts, host port-drift alerts, Pi-hole / AdGuard Home / `dnsmasq` DNS query visibility with DGA/punycode heuristics, and TLS certificate expiry monitoring.
- **Multi-Host Hub/Spoke**: Connect remote Linux servers/Raspberry Pis via `sensors/radar_spoke.py` over Tailscale, WireGuard, or SSH tunnels.

---

## License

MIT License — see [LICENSE](LICENSE).

---

## Production Security Notes
1. **Keep the Control Plane private**: Bind to `127.0.0.1` and access remotely over Tailscale/WireGuard or an SSH tunnel (`ssh -L 8765:127.0.0.1:8765 user@host`).
2. **Least-Privilege `nftables` (Optional Armed Mode)**: Rather than running RADAR as `root`, grant `sudo -n` only for `/usr/sbin/nft` if you choose to arm live firewall drops.

---

## Device Lab (Network & LAN → right-hand panel)

Click any device on the 3D map **or any row in the LAN table** and it opens in the Device Lab:

- **What is this?** — a plain-English lesson: what kind of device it probably is, the clues RADAR used (MAC vendor / randomized MAC, names, ports, UPnP), and what its neighbor state means.
- **Scan Lab** — run any scan on that one device. Each scan explains *what it does*, *how it works on the wire*, *what you learn*, how noisy it is, and shows the exact command (click to copy):
  Name Lookups · Is It Alive? · Quick Port Scan · Service & Version · Safe Scripts (NSE default) · OS Fingerprint · UDP Top 50 · All 65,535 TCP · Route/Hops
- **Results & history** — findings are explained one by one, every open port expands into a protocol lesson, raw tool output is available, and the last 25 runs per device are kept (`scan_runs` table).
- Walk through devices with **◀ ▶** or the `[` `]` keys. **Network 101** at the top of the tab explains IPs, MACs, ARP, ports and neighbor states (open by default in Learner Mode).

OS Fingerprint and UDP scans need raw sockets. To enable them without running RADAR as root:

```bash
sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip /usr/bin/nmap
```

Only scan devices you own or are allowed to test — on shared Wi-Fi (campus, office, hotel) port/OS scans of other people's devices can break the network's acceptable-use policy.

**Discovery on large networks:** active sweeps stay capped at one /24 per target, but RADAR now also sweeps the router's /24 when the router sits outside yours (common on /14–/16 campus networks), and you can type any other /24 into the CIDR box.
