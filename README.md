# RADAR — System, Network & Active Web Defense Control Plane

RADAR is a single-launcher (`.sh`) local operations and security dashboard designed for Linux hosts and multi-site web stacks.

## Requirements

- **Linux** (tested on Fedora 44; Debian/Ubuntu, Arch, openSUSE and Alpine package names are mapped too)
- **python3 3.9+** — on Debian/Ubuntu also `sudo apt install python3-venv`
- **git** (to clone) and **curl** (used to fetch Trivy when the distro doesn't package it)
- **sudo** rights, once, so the scan tools can be installed

Everything else (Python packages, scan tools, auth token, database) is set up automatically on first run.

## Install on a new machine

```bash
git clone https://github.com/<your-user>/radar.git
cd radar
./radar.sh
```

On the **first** run, `./radar.sh`:

1. Creates `.venv/` and installs `requirements.txt` into it.
2. Installs any missing **scan tools** (see below) — it asks for your sudo password once.
3. Generates a fresh auth token in `.radar_token` (`chmod 600`).
4. Starts the server on `127.0.0.1:8765` and opens the dashboard in your browser.

Later runs skip whatever is already in place, so startup is fast and doesn't ask for a password again.

If you see `Permission denied` (the executable bit got lost, e.g. after a zip download), run it through bash instead — it works identically:

```bash
bash radar.sh
```

### Options

| Option | What it does |
|---|---|
| `--port 8765` | Port to listen on (default `8765`) |
| `--host 127.0.0.1` | Bind address (default loopback — keep it that way, see Security Notes) |
| `--no-browser` | Don't open a browser (headless / SSH-tunnel use) |
| `--skip-tools` | Don't check for or install system scan tools |
| `--install-tools` | Retry installing tools that failed on an earlier run |
| `--check` | Run the pytest suite and exit |

### Scan tools

RADAR drives these external programs. `install-tools.sh` (run automatically by `radar.sh`) installs any that are missing using your distro's package manager (`dnf`, `apt`, `pacman`, `zypper`, `yum` or `apk`):

| Tool | Used for |
|---|---|
| `nmap` | LAN discovery, port / service / OS / UDP scans |
| `arp-scan` | Fast ARP sweep of the local network |
| `tcpdump`, `tshark` | Passive packet capture |
| `avahi-browse`, `avahi-resolve`, `dig` | mDNS / DNS name lookups |
| `tracepath` | Route / hop discovery |
| `iw`, `iwgetid` | Wi-Fi interface and SSID |
| `trivy` | Container image vulnerability scans |
| `suricata`, `zeek` | IDS event ingestion |
| `yara` | Malware signature scans |
| `p0f` | Passive OS fingerprinting |

Details:

- **nmap raw sockets:** after installing nmap the script runs `setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip` on the nmap binary, so OS-fingerprint and UDP scans work while RADAR itself stays an unprivileged user.
- **Trivy** falls back to Aqua Security's official installer into the project-local `.tools/bin/` (no root needed) when the distro has no package. `radar.sh` puts that directory on the server's `PATH`.
- **Not every tool exists on every distro** (e.g. `zeek` usually needs the [Zeek OBS repo](https://zeek.org/get-zeek/); Fedora no longer ships `iwgetid`). Those are reported and skipped — RADAR still starts and the related feature just shows as unavailable. Tools that couldn't be installed are remembered in `.tools/attempted` so you aren't prompted every launch; use `./radar.sh --install-tools` to retry.
- With no terminal for a sudo prompt (e.g. started from a service), system packages are skipped with a warning — run `./install-tools.sh` once in a terminal.

```bash
./install-tools.sh --status    # show what is / isn't installed
./install-tools.sh             # install anything missing
./install-tools.sh --force     # also retry tools that failed before
```

### Updating

```bash
git pull
./radar.sh
```

If `requirements.txt` changed, the Python dependencies are reinstalled automatically.

### Troubleshooting

- **`address already in use` on port 8765** — RADAR (or something else) is already running. Open the existing one, or find and stop it:
  ```bash
  ss -ltnp | grep 8765     # shows the PID
  kill <pid>
  ```
  Or run a second instance on another port: `./radar.sh --port 8766`.
- **`yara-python` fails to build** — it needs a C compiler and Python headers. The installer warns and continues; RADAR falls back to the `yara` CLI binary.
- **Lost the dashboard link** — it's `http://127.0.0.1:8765/?token=$(cat .radar_token)`.

### What is *not* in the repository

`.gitignore` keeps machine-local state out of git: `.radar_token` (your secret auth token), `.venv/`, `.tools/`, `data/` (the sqlite database with your scan history and LAN inventory) and `dist/`. Each machine generates its own on first run. **Never commit `.radar_token` or `data/`.**

### Offline copy (without GitHub)

`./package.sh` builds a clean archive in `dist/` (e.g. `dist/radar-20261203.tar.gz` + `.sha256`) with the same exclusions. On the target: `tar xzf radar-*.tar.gz && cd radar && ./radar.sh`.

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
  - `sensors/nginx_tailer.py` for zero-code Nginx/Caddy access log ingestion

### Phase 3: Containment, Deception Jail, Tarpit & Abuse Reporting
- **Honeypot Jail (`/jail/*`)**: Serves convincing decoy `.env` honey-tokens, fake admin portals, and fake API keys while recording every payload and login attempt into the **Honeypot Jail Session Replay**.
- **Async Tarpit (`/tarpit/*`)**: Streams slow fake directory trees to stall automated scanners without blocking worker threads.
- **Safe `nftables` Enforcement**: Starts in **DRY-RUN** mode by default. Uses a dedicated `inet radar_shield` table with TTL timeouts and strict allowlist guards (`127.0.0.0/8`, `::1/128`, plus any operator allowlist entries) to prevent self-lockout.
- **Threat-Intel & Abuse Reporting**: Enriches public IPs with reverse DNS, RDAP network/abuse contacts, and optional AbuseIPDB checks (`ABUSEIPDB_API_KEY`), generating ready-to-send abuse report packets.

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

OS Fingerprint and UDP scans need raw sockets. `./radar.sh` grants this to nmap automatically when it installs the scan tools; to do it by hand (without running RADAR as root):

```bash
sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip "$(readlink -f "$(command -v nmap)")"
```

Only scan devices you own or are allowed to test — on shared Wi-Fi (campus, office, hotel) port/OS scans of other people's devices can break the network's acceptable-use policy.

**Discovery on large networks:** active sweeps stay capped at one /24 per target, but RADAR now also sweeps the router's /24 when the router sits outside yours (common on /14–/16 campus networks), and you can type any other /24 into the CIDR box.

### Router Geo-Cache — remember where each router lives

Open any gateway node in the Device Lab to see a **📍 Router Location** card (plus its live Wi-Fi SSID, when connected over Wi-Fi). It keys off the router's MAC address — stable across visits to the same place, unlike your own client MAC — so once tagged, the same router is recognized instantly next time, with no new lookup.

- **Locate this router**: makes a single outbound public-IP geolocation lookup (ipinfo.io, falling back to ip-api.com) and caches the approximate city/region forever for that MAC. Never looks it up again once cached.
- **Set manually / Edit**: name it (e.g. "Home", "Office") and/or pin exact coordinates — overrides or fills in the auto suggestion.
- **Forget**: deletes the cached entry for that router.

Set `RADAR_GEOCACHE_AUTO=0` to disable the automatic lookup entirely and go fully manual/offline — no outbound calls, ever.
