"""Plain-language educational threat, tactic, and anomaly explainer for RADAR."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from backend.security.payload_decoder import analyze_payload, fingerprint_http_client


# Knowledge base keyed by RADAR category, lure name, process flag, docker flag, or socket rule.
# Each entry provides plain-language teaching context for learners.
THREAT_CATALOG: Dict[str, Dict[str, Any]] = {
    # --- Web Threat Detector Categories ---
    "port_probe": {
        "title": "Decoy Port Touched (Host Tripwire)",
        "tactic": "Discovery — Network Service Scanning (MITRE ATT&CK T1046)",
        "exploit_type": "Port knock against a decoy service on this machine",
        "summary": "A device connected to a port on THIS computer where RADAR runs a decoy. Nothing real listens there, so no legitimate app would ever connect.",
        "why_template": "{subject} connected to {target}. That port is a RADAR tripwire: {details}",
        "what_it_was_doing": "Scanners and malware sweep networks for remote-desktop (3389), VNC (5900), databases (3306/6379/27017), Android debug (5555) and router-management (7547) ports, because those are often left open with weak passwords. Touching one decoy usually means something is looking around.",
        "benign_vs_malicious": "Occasionally benign: a network-inventory app, a misconfigured client, or YOU running nmap from another device. A single touch is a warning; several decoys in a row (see 'Port Scan') is deliberate scanning.",
        "next_steps": [
            "Find the device: open Network & LAN and click the IP in the Device Lab — check its vendor and name.",
            "If it's one of your own devices running a scanner app, Allowlist it so it stops being scored.",
            "If you don't recognise it, run the Device Lab basics on it, and consider banning it once the firewall is armed.",
        ],
    },
    "port_scan": {
        "title": "Port Scan Against This Machine",
        "tactic": "Discovery — Network Service Scanning (MITRE ATT&CK T1046)",
        "exploit_type": "Multi-port sweep (nmap / masscan / malware worm style)",
        "summary": "One device touched three or more different decoy ports on this computer within two minutes — the signature of a port scan.",
        "why_template": "{details}",
        "what_it_was_doing": "A port scan maps which services a computer offers so the attacker can choose what to attack next (e.g. guess passwords on SSH/RDP, exploit an old database). Worms on infected PCs and IoT gadgets do this automatically to spread.",
        "benign_vs_malicious": "Benign only if you or someone you trust is scanning on purpose (like RADAR's own Device Lab from another machine). Otherwise treat it as hostile reconnaissance — and check whether the scanning device itself is compromised.",
        "next_steps": [
            "Identify the source device in Network & LAN → Device Lab (vendor, hostname, open ports).",
            "If it's a device you own, it may be infected — run a malware scan or factory-reset IoT gadgets.",
            "Arm the firewall (Threat Radar → policy) so Auto-Enforce actually drops traffic from repeat scanners.",
            "Review Listening Ports: anything exposed on ALL INTERFACES that doesn't need to be is attack surface.",
        ],
    },
    "inbound_connection": {
        "title": "Remote Device Connected to a Real Service",
        "tactic": "Initial Access surface — exposed service (informational)",
        "exploit_type": "Inbound TCP connection to a listening port",
        "summary": "Another device opened a connection to a REAL service on this computer (one listening on all interfaces).",
        "why_template": "{details}",
        "what_it_was_doing": "This is how normal file sharing, remote access or dev servers work — but it also means that service is reachable from the network. 'Half-open' means the device started a TCP handshake and never finished it, a classic stealth-scan (SYN scan) pattern.",
        "benign_vs_malicious": "Usually benign if you expected it (your phone syncing, a casting session, you testing a web app). Suspicious if you don't recognise the device or the service shouldn't be reachable at all.",
        "next_steps": [
            "Check the Listening Ports table: if this service doesn't need the network, bind it to 127.0.0.1 or stop it.",
            "Identify the remote device in Network & LAN.",
            "Enable a host firewall (e.g. `sudo ufw enable`) so only services you choose are reachable.",
        ],
    },
    "canary_tripwire": {
        "title": "Canary / Honeypot Tripwire Triggered",
        "tactic": "Discovery & Reconnaissance (MITRE ATT&CK TA0043 / TA0007)",
        "exploit_type": "Hidden File / Admin Backup Hunting (Deception Tripwire)",
        "summary": "Someone requested a fake secret file or hidden admin path that no real user or link ever visits.",
        "why_template": "The client requested a trap URL ({target}) that is planted strictly as a tripwire — legitimate browsers never navigate here.",
        "what_it_was_doing": "Attackers and automated scanners guess high-value filenames like backup archives, debug keys, or .env copies hoping a developer accidentally left sensitive credentials exposed on the web server.",
        "benign_vs_malicious": "Almost always malicious or automated scanning. Unlike a typo on a normal page, hitting a seeded canary path indicates active probing.",
        "next_steps": [
            "Check the Threat Events table to see what else this IP requested before or after hitting the trap.",
            "If score escalated to Jail, review the Honeypot Jail Session Replay to see what fake data or login forms they interacted with.",
            "Verify your real web apps do not actually expose backups, .env files, or debug endpoints.",
        ],
    },
    "scanner_ua": {
        "title": "Known Attack Scanner Tool Detected",
        "tactic": "Reconnaissance & Vulnerability Scanning (MITRE ATT&CK TA0043)",
        "exploit_type": "Automated Security / Exploit Tooling",
        "summary": "The request arrived with a User-Agent signature belonging to a known penetration-testing or exploitation tool.",
        "why_template": "The HTTP User-Agent header ({user_agent}) matched a known offensive security scanner signature.",
        "what_it_was_doing": "Tools like sqlmap (automated SQL injection), nikto (web server misconfig scanner), nuclei (template vulnerability scanner), ffuf/gobuster (directory brute-forcing), and hydra (password cracking) systematically test thousands of paths or payloads to find a weak spot.",
        "benign_vs_malicious": "Malicious unless *you* or an authorized tester are intentionally running that scanner against your own site.",
        "next_steps": [
            "Check which site and paths the scanner targeted to see if any returned 200 OK instead of 404/403.",
            "Keep Auto-Enforce enabled so repeated scanner hits automatically move from Tarpit (slowing the bot down) to Jail or Ban.",
            "Remember: stealthy attackers often spoof normal Chrome/Mozilla User-Agents, so combine UA detection with payload and burst rules.",
        ],
    },
    "recon_probe": {
        "title": "Sensitive Path / File Reconnaissance",
        "tactic": "Reconnaissance & Credential Access (MITRE ATT&CK TA0043 / TA0006)",
        "exploit_type": "Exposed Config, Source Repo, or Admin Panel Probing",
        "summary": "Someone probed for sensitive server files (.env, .git, .ssh, wp-login, phpmyadmin) that shouldn't be public.",
        "why_template": "The requested path ({target}) matches a high-value configuration, version-control, or admin login path.",
        "what_it_was_doing": "Before launching an exploit, attackers map out what software you run and look for leaked secrets—such as database passwords in /.env, source code in /.git/, cloud keys in /.aws/, or admin portals like /wp-login.php and /phpmyadmin.",
        "benign_vs_malicious": "Very common background internet 'drive-by' noise from bots scanning the entire IPv4 space. Dangerous only if your server actually serves those files (HTTP 200) instead of blocking or 404ing them.",
        "next_steps": [
            "Check the HTTP status code: 404/403 means your server did not expose it; 200 OK means inspect that path immediately!",
            "Make sure web roots never serve hidden dotfiles (.*, .git, .env) in Nginx/Caddy/Express/FastAPI.",
        ],
    },
    "sqli_probe": {
        "title": "SQL Injection (SQLi) Attempt",
        "tactic": "Initial Access / Collection (MITRE ATT&CK TA0001 / TA0009)",
        "exploit_type": "SQL Injection (CWE-89)",
        "summary": "The request contained database SQL keywords trying to manipulate backend database queries.",
        "why_template": "RADAR matched SQL injection syntax ({evidence}) inside the URL query or request body.",
        "what_it_was_doing": "Instead of sending normal text (like a search term or username), the attacker injected SQL commands like UNION SELECT, OR '1'='1', SLEEP(), or information_schema to trick the app into dumping database tables, bypassing login, or confirming blind injection via timing delays.",
        "benign_vs_malicious": "Strongly malicious (unless a user literally typed SQL code into a technical forum or search box). Even a single probe shows active exploitation testing.",
        "next_steps": [
            "Inspect the raw Target / sample to see which parameter (e.g., ?q=, ?id=) was targeted.",
            "Verify your backend code uses parameterized queries / prepared statements (never f-strings or string concatenation in SQL).",
            "Consider jailing or banning the IP if it continues probing multiple endpoints.",
        ],
    },
    "xss_probe": {
        "title": "Cross-Site Scripting (XSS) Attempt",
        "tactic": "Execution / Credential Theft (MITRE ATT&CK TA0002 / TA0006)",
        "exploit_type": "Cross-Site Scripting — XSS (CWE-79)",
        "summary": "The request tried to inject executable JavaScript/HTML tags into the application.",
        "why_template": "RADAR detected HTML/JavaScript execution syntax ({evidence}) in the request parameters or body.",
        "what_it_was_doing": "If a web page reflects user input without escaping it, injected tags like <script> or event handlers like onerror= run inside other visitors' browsers—allowing attackers to steal session cookies, hijack accounts, or redirect users.",
        "benign_vs_malicious": "Usually automated vulnerability scanning or targeted XSS testing; occasionally triggered by users pasting raw HTML snippets.",
        "next_steps": [
            "Check whether the targeted endpoint echoes user input back into HTML.",
            "Ensure templates auto-escape output and use Content-Security-Policy (CSP) headers plus HttpOnly cookies.",
        ],
    },
    "path_traversal": {
        "title": "Path / Directory Traversal Attempt",
        "tactic": "Collection / Credential Access (MITRE ATT&CK TA0009 / TA0006)",
        "exploit_type": "Directory Traversal / Arbitrary File Read (CWE-22)",
        "summary": "The request used '../' sequences or OS file paths (/etc/passwd) to escape the web folder and read host files.",
        "why_template": "RADAR matched directory-climbing sequences or sensitive Linux file paths ({evidence}).",
        "what_it_was_doing": "By passing sequences like ../../../etc/passwd or /proc/self/environ into a file-download or image parameter, an attacker tries to trick the server into reading private OS files, source code, or environment variables containing secrets.",
        "benign_vs_malicious": "Malicious. Normal browsers and legitimate API clients do not send ../ traversal payloads or /etc/passwd paths.",
        "next_steps": [
            "Confirm the targeted route does not pass raw user input directly to open() or send_file().",
            "Resolve and verify paths stay inside an allowed base directory (e.g., Path.resolve().is_relative_to(base)).",
        ],
    },
    "ssrf_probe": {
        "title": "Server-Side Request Forgery (SSRF) Attempt",
        "tactic": "Discovery / Credential Access (MITRE ATT&CK TA0007 / TA0006)",
        "exploit_type": "SSRF Cloud Metadata Probe (CWE-918)",
        "summary": "The request referenced internal cloud metadata IPs (169.254.169.254) to trick your server into fetching secrets.",
        "why_template": "RADAR detected an internal cloud metadata address ({evidence}) inside the request.",
        "what_it_was_doing": "When a web app fetches a URL provided by a user (like a webhook, avatar URL, or PDF generator), attackers supply 169.254.169.254 (AWS/DigitalOcean/GCP metadata) to make the server fetch its own IAM cloud credentials or internal network services.",
        "benign_vs_malicious": "Critical / malicious. External web visitors have no legitimate reason to send cloud link-local metadata addresses.",
        "next_steps": [
            "Identify any feature on that route that makes outbound HTTP requests based on user input.",
            "Block private/link-local/loopback IP ranges on outbound server fetches and enforce IMDSv2 on cloud instances.",
        ],
    },
    "rce_ssti_probe": {
        "title": "Remote Code / Template Injection (RCE / SSTI)",
        "tactic": "Execution (MITRE ATT&CK TA0002)",
        "exploit_type": "OS Command Injection / SSTI / Log4Shell (CWE-78 / CWE-94)",
        "summary": "The request attempted to run shell commands, JNDI lookups, or server template expressions on your host.",
        "why_template": "RADAR matched shell command chaining, JNDI (${jndi:...}), or template injection ({{7*7}}) syntax ({evidence}).",
        "what_it_was_doing": "This is an attempt to break out of the web app and execute arbitrary OS commands directly on your machine—often to install cryptominers, backdoors, or reverse shells. Probes like {{7*7}} test if the server evaluates template math (if it replies '49', the attacker knows they can run code).",
        "benign_vs_malicious": "High-severity malicious probe. Immediate containment (Jail/Ban) is warranted if repeated.",
        "next_steps": [
            "Verify your web app never passes user input into shell=True, eval(), os.system(), or unescaped template strings.",
            "Check System & GPU -> Process Anomaly Alerts to confirm no unexpected shells or curl/wget processes spawned.",
        ],
    },
    "burst_scan": {
        "title": "High-Velocity 401/403/404 Error Burst (Fuzzing)",
        "tactic": "Discovery / Credential Access (MITRE ATT&CK TA0043 / TA0006)",
        "exploit_type": "Directory Brute-Forcing / Endpoint Fuzzing",
        "summary": "One IP triggered 10+ 'Not Found' or 'Unauthorized' errors within 60 seconds, typical of automated fuzzing.",
        "why_template": "This IP accumulated rapid 401/403/404 HTTP responses in a 60-second sliding window ({details}).",
        "what_it_was_doing": "Even without an obvious scanner User-Agent, brute-force wordlists and login-stuffing bots generate dozens of 404/401/403 errors per minute as they guess hidden URLs, API routes, or passwords.",
        "benign_vs_malicious": "Usually automated fuzzing or broken scraper bots; occasionally caused by a misconfigured frontend asset loop.",
        "next_steps": [
            "Look at the Live Attack & Probe Feed for this IP to see whether it's guessing admin paths or hitting a broken link.",
            "Tarpitting slows down fuzzers dramatically without breaking real users.",
        ],
    },

    # --- Security & Integrity Alerts (LAN, Host, Docker, Containment) ---
    "new_lan_device": {
        "title": "New Device Joined Local Network",
        "tactic": "Discovery / Potential Rogue Device (Asset Visibility)",
        "exploit_type": "New MAC/IP Observation on LAN",
        "summary": "A device with an unfamiliar IP/MAC combination appeared on your local router/subnet.",
        "why_template": "RADAR's LAN/ARP sweep saw a device ({subject}) that was not previously stored in your local device table.",
        "what_it_was_doing": "It answered an ARP/ping probe or sent traffic on your local Wi-Fi/Ethernet segment. This is how you catch unauthorized devices plugging into a private network—or simply spot phones, laptops, TVs, and IoT gadgets connecting.",
        "benign_vs_malicious": "On campus, office, or shared Wi-Fi networks, new devices appear constantly and are normal neighbors. On a locked-down home/lab LAN, an unknown vendor or unexpected device is worth investigating.",
        "next_steps": [
            "Go to Network & LAN, click the device on the 3D map or table, and check its OUI Vendor, Hostname, and Device Type.",
            "Click 'Nmap' on the device to see what services it exposes (e.g., AirPlay/Cast = phone/TV, SSH/SMB = computer).",
            "If it's yours, give it a custom label and click 'Save / Trust'. If you only want alerts for real hardware MACs, keep 'Ignore Random MAC Alerts' checked.",
        ],
    },
    "gateway_mac_change": {
        "title": "Gateway MAC Address Changed (Possible ARP Spoofing)",
        "tactic": "Adversary-in-the-Middle / Credential Access (MITRE ATT&CK TA0006 / TA0009)",
        "exploit_type": "ARP Spoofing / Rogue Gateway (MitM)",
        "summary": "Your default router's hardware MAC address changed unexpectedly—a classic sign of an ARP spoofing attack.",
        "why_template": "The IP of your default gateway ({subject}) is now answering with a different hardware MAC address than before ({details}).",
        "what_it_was_doing": "In an ARP spoofing (Man-in-the-Middle) attack, another machine on the same Wi-Fi/LAN sends fake ARP replies claiming 'I am the router,' tricking your computer into routing all internet traffic through the attacker so they can sniff or tamper with it.",
        "benign_vs_malicious": "CRITICAL check: on enterprise/campus Wi-Fi with multiple access points or HSRP/VRRP failover routers, gateway MACs can legitimately switch when roaming. On a single home router, a sudden MAC change without replacing the router is suspicious.",
        "next_steps": [
            "Look up both the old and new MAC vendor in RADAR's Network & LAN tab (if both are Cisco/Aruba/Ubiquiti enterprise APs, it may be normal failover/roaming; if one is a random laptop/VM vendor, be cautious).",
            "Verify you are using HTTPS/TLS or a VPN (WireGuard/Tailscale) on untrusted shared networks so traffic stays encrypted even if ARP is spoofed.",
        ],
    },
    "mac_ip_conflict": {
        "title": "One MAC Address Claiming Multiple IPs",
        "tactic": "Defense Evasion / Network Anomaly",
        "exploit_type": "IP Aliasing, DHCP Churn, or MAC Spoofing",
        "summary": "A single physical network card (MAC) appeared active on two different IP addresses at the same time.",
        "why_template": "RADAR observed the same hardware MAC ({subject}) responding as REACHABLE on two different IPs within 2 minutes ({details}).",
        "what_it_was_doing": "Either a device renewed its DHCP lease and briefly held two IPs, a host has virtual interfaces/VMs bridged on one NIC, or a device is spoofing MACs/IPs.",
        "benign_vs_malicious": "Often benign (DHCP renewal, dual-IP servers, or VM bridges), but worth noting if an unknown device is impersonating another host.",
        "next_steps": [
            "Check both IPs in the LAN Neighbor table to see if they belong to the same router, VM host, or dock.",
        ],
    },
    "proc_deleted_binary": {
        "title": "Process Running From a Deleted Executable",
        "tactic": "Defense Evasion (MITRE ATT&CK TA0005)",
        "exploit_type": "Fileless / Unlinked Binary Execution",
        "summary": "A running program's executable file on disk was deleted while the process kept running in memory.",
        "why_template": "The OS process executable path for {subject} ends with '(deleted)', meaning its binary was removed from disk after launch.",
        "what_it_was_doing": "Malware often deletes its own file right after starting so investigators can't find or inspect the binary on disk. However, normal Linux package updates (apt/snap upgrading Chrome, Firefox, or system daemons while open) also leave '(deleted)' until the app restarts.",
        "benign_vs_malicious": "Check timing: if you just ran `apt upgrade` or auto-updates ran, it's harmless (restart the app). If an unfamiliar process in /tmp or under a weird user is '(deleted)', investigate immediately.",
        "next_steps": [
            "Look at the process name, user, and command line in System & GPU -> Active Processes.",
            "If it's a normal desktop app or system service updated recently, restarting it clears the flag.",
        ],
    },
    "proc_tmp_execution": {
        "title": "Program Executing From /tmp or /dev/shm",
        "tactic": "Execution & Defense Evasion (MITRE ATT&CK TA0002 / TA0005)",
        "exploit_type": "Staging & Execution in World-Writable Temp Storage",
        "summary": "A program is running directly out of a temporary directory (/tmp, /var/tmp, or RAM-backed /dev/shm).",
        "why_template": "Process {subject} was launched from a world-writable temporary path ({details}).",
        "what_it_was_doing": "Normal installed Linux apps live in /usr/bin, /opt, or user home folders. Attackers and cryptominers routinely drop payloads into /tmp or /dev/shm (which is in RAM and requires no root permissions) and run them from there.",
        "benign_vs_malicious": "Some installers, AppImages, or developer test scripts briefly unpack into /tmp, so check the command line—but unknown binaries in /dev/shm or /tmp are a classic compromise indicator.",
        "next_steps": [
            "Inspect the full command line and parent process in System & GPU.",
            "Check Network & LAN -> Active Sockets to see if that PID is making outbound network connections.",
        ],
    },
    "proc_suspicious_spawn": {
        "title": "Web / Database Server Spawned a Shell or Downloader",
        "tactic": "Execution (MITRE ATT&CK TA0002)",
        "exploit_type": "Webshell / Command Injection Post-Exploitation",
        "summary": "A server daemon (like nginx, apache, postgres, redis, or node) launched a shell (bash/sh) or downloader (curl/wget).",
        "why_template": "A web/DB parent process spawned a child shell or fetch utility ({subject}).",
        "what_it_was_doing": "Web servers and databases should serve pages or queries—they almost never need to open /bin/bash, sh, python, curl, or wget. When they do, it often means an attacker exploited a command-injection flaw or webshell to run OS commands or pull down a second-stage payload.",
        "benign_vs_malicious": "High-signal alert. Unless you intentionally configured a Node/Python dev server to shell out to curl/bash, treat this as a serious indicator.",
        "next_steps": [
            "Inspect the child command line and parent PID in System & GPU.",
            "Check Threat Radar & Jail and your web server logs around that timestamp for RCE/SSTI probes.",
            "Check Active Sockets for reverse-shell outbound connections from that process.",
        ],
    },
    "docker_posture_risk": {
        "title": "Container Running With Elevated Host Privileges",
        "tactic": "Privilege Escalation / Container Escape (MITRE ATT&CK TA0004)",
        "exploit_type": "Privileged Container or Exposed docker.sock",
        "summary": "A Docker container has permissions (--privileged or mounted docker.sock) that can let it take over the host.",
        "why_template": "Docker inspect showed risky host-level flags on container {subject} ({details}).",
        "what_it_was_doing": "Containers are meant to be isolated sandboxes. Passing --privileged disables kernel isolation, and mounting /var/run/docker.sock lets the container spin up new root containers on your host—meaning any bug inside that container becomes full root access on your PC.",
        "benign_vs_malicious": "Not an active attack by itself, but a major security posture weakness (misconfiguration). Infrastructure tools like Portainer/Traefik sometimes intentionally mount docker.sock.",
        "next_steps": [
            "Verify whether that container genuinely needs privileged mode or docker.sock.",
            "If not required, remove `privileged: true` or use a read-only Docker socket proxy.",
        ],
    },
    "docker_privileged": {
        "title": "Docker --privileged Mode Enabled",
        "tactic": "Privilege Escalation (MITRE ATT&CK TA0004)",
        "exploit_type": "Container Escape Risk (Full Host Capabilities)",
        "summary": "This container has nearly full root access to host hardware and kernel devices.",
        "why_template": "Docker HostConfig.Privileged is true for container {subject}.",
        "what_it_was_doing": "If an attacker compromises an app inside a privileged container, they can mount the host disk and escape onto the host OS.",
        "benign_vs_malicious": "Configuration risk. Replace --privileged with specific `--cap-add` capabilities whenever possible.",
        "next_steps": ["Drop `privileged: true` and grant only the exact Linux capabilities the container needs."],
    },
    "docker_sock_mounted": {
        "title": "Docker Socket (/var/run/docker.sock) Mounted",
        "tactic": "Privilege Escalation (MITRE ATT&CK TA0004)",
        "exploit_type": "Host Docker Daemon Control",
        "summary": "This container can talk directly to the host Docker daemon to create or control any container.",
        "why_template": "Container {subject} mounts the host Docker socket.",
        "what_it_was_doing": "Control over docker.sock is effectively equivalent to root access on the host machine.",
        "benign_vs_malicious": "Common for reverse proxies (Traefik) or management UIs (Portainer), risky for untrusted apps.",
        "next_steps": ["Ensure the container image is trusted, or place a restricted docker-socket-proxy in front of it."],
    },
    "docker_host_network": {
        "title": "Docker Host Network Mode (--network host)",
        "tactic": "Lateral Movement / Exposure",
        "exploit_type": "Network Namespace Bypass",
        "summary": "This container shares the host machine's network interface directly instead of using an isolated Docker bridge.",
        "why_template": "Container {subject} is configured with NetworkMode=host.",
        "what_it_was_doing": "Any port the container opens binds directly on your machine's network interfaces, bypassing Docker's port-mapping firewall rules.",
        "benign_vs_malicious": "Sometimes intentional for mDNS/UPnP/LAN services; just be aware its ports are exposed directly.",
        "next_steps": ["Check Listening Ports & Exposure Audit in Network & LAN to verify what ports it opened."],
    },
    "unusual_outbound_port": {
        "title": "Socket Talking on Classic C2 / Backdoor Port",
        "tactic": "Command & Control (MITRE ATT&CK TA0011)",
        "exploit_type": "Reverse Shell / IRC Bot / Tor / Implant Port",
        "summary": "An active socket connection is using a port famously associated with reverse shells, Tor, or backdoors.",
        "why_template": "RADAR flagged socket connection {subject} because remote port {port} is in the unusual/C2 watchlist (4444, 1337, 31337, 5555, 6666/6667, 9001, 9050).",
        "what_it_was_doing": "Port 4444 is the default Metasploit reverse-shell port; 1337/31337 are classic backdoor ports; 6666/6667 are IRC botnet channels; 9001/9050 are commonly used by Tor relays or C2 listeners. An infected machine often opens an outbound connection to one of these ports so an attacker gets a remote shell.",
        "benign_vs_malicious": "High signal if an unexpected process (like sh, bash, python, or unknown binary) owns the socket. Occasionally benign if you deliberately run Tor (9050), adb (5555), or a local dev tool on that port.",
        "next_steps": [
            "Check which Process owns the socket in Active Socket Connections.",
            "Click 'Ban' if the remote peer is unauthorized, or inspect the process in System & GPU.",
        ],
    },
    "auto_jailed": {
        "title": "Actor Auto-Escalated to Honeypot Jail",
        "tactic": "Active Defense / Deception Containment",
        "exploit_type": "Automated Threat Score Escalation",
        "summary": "An external IP racked up enough threat points to be redirected into RADAR's decoy honeypot sandbox.",
        "why_template": "The actor's sliding-window risk score crossed RADAR's jail threshold ({details}).",
        "what_it_was_doing": "Instead of letting the attacker probe real routes, sensors forward their requests to /jail/* where they receive fake secrets and login forms while every payload is recorded.",
        "benign_vs_malicious": "Confirms repeated hostile probing from that IP.",
        "next_steps": ["Check Honeypot Jail Session Replay to watch what credentials or exploits they try inside the decoy."],
    },
    "auto_banned": {
        "title": "Actor Auto-Escalated to Firewall Ban",
        "tactic": "Active Defense / Network Containment",
        "exploit_type": "Automated Threat Score Escalation (Critical)",
        "summary": "An IP crossed RADAR's ban threshold and was marked banned (live drop if nftables is armed, or logged in dry-run).",
        "why_template": "The actor's risk score crossed the ban threshold ({details}).",
        "what_it_was_doing": "Repeated high-severity exploits (like canary hits, SSRF, RCE, or SQLi) triggered automatic blocking.",
        "benign_vs_malicious": "High-confidence hostile activity.",
        "next_steps": [
            "Use RDAP Lookup and Report in Threat Radar to see who owns the IP block and generate an abuse report.",
            "If this was a false positive during testing, click 'Allow' or 'Reset'.",
        ],
    },
    "manual_jailed": {
        "title": "Operator Manually Jailed IP",
        "tactic": "Active Defense / Deception Containment",
        "exploit_type": "Manual Operator Containment",
        "summary": "You (or an operator) manually confined this IP into the honeypot jail.",
        "why_template": "Operator applied jail containment to {subject} ({details}).",
        "what_it_was_doing": "Requests from this IP are routed to decoy endpoints for observation.",
        "benign_vs_malicious": "Operator-initiated containment.",
        "next_steps": ["Watch Honeypot Jail Session Replay for follow-up activity, or Reset/Allowlist when done."],
    },
    "manual_banned": {
        "title": "Operator Manually Banned IP",
        "tactic": "Active Defense / Network Containment",
        "exploit_type": "Manual Operator Block",
        "summary": "You (or an operator) manually banned this IP from accessing protected services.",
        "why_template": "Operator applied ban containment to {subject} ({details}).",
        "what_it_was_doing": "Blocked via RADAR sensor decisions (and nftables drop if firewall is armed).",
        "benign_vs_malicious": "Operator-initiated block.",
        "next_steps": ["Review Enforcement & Firewall Audit Log to verify whether it ran in dry_run or armed mode."],
    },
    "webhook_test": {
        "title": "Webhook Connectivity Test",
        "tactic": "System Health / Alerting Verification",
        "exploit_type": "Test Notification",
        "summary": "A test alert sent to verify your Discord/Slack/ntfy/JSON webhook integration.",
        "why_template": "Triggered manually via 'Test Webhook'.",
        "what_it_was_doing": "Confirming outbound alert delivery works.",
        "benign_vs_malicious": "Benign test.",
        "next_steps": ["Verify the message arrived in your destination channel."],
    },

    # --- Honeypot Lures ---
    "fake_env_secrets": {
        "title": "Decoy .env Secrets Lure Hit",
        "tactic": "Credential Access (MITRE ATT&CK TA0006)",
        "exploit_type": "Environment Secret Harvesting (Honey-Token)",
        "summary": "The confined attacker fetched fake database passwords and AWS honey-token keys from a decoy .env file.",
        "why_template": "The actor hit {target} inside the honeypot jail and received fake AWS/DB credentials.",
        "what_it_was_doing": "Attackers scan for .env files because developers often store cloud API keys and database passwords there. RADAR served trackable fake honey-tokens instead.",
        "benign_vs_malicious": "Confirms active credential hunting.",
        "next_steps": ["Review the actor's IP with RDAP and note whether they subsequently try using the honey-token."],
    },
    "fake_api_keys": {
        "title": "Decoy Debug API Key Lure Hit",
        "tactic": "Credential Access (MITRE ATT&CK TA0006)",
        "exploit_type": "Internal API Token Harvesting",
        "summary": "The attacker queried a fake internal auth/debug endpoint looking for live API tokens.",
        "why_template": "The actor requested {target} in the honeypot jail and received a decoy JSON auth token.",
        "what_it_was_doing": "Looking for unauthenticated debug or internal API routes that leak bearer tokens.",
        "benign_vs_malicious": "Confirms automated or manual API exploitation.",
        "next_steps": ["Generate an Abuse Report packet if the actor is external and persistent."],
    },
    "fake_admin_portal": {
        "title": "Decoy Admin Portal Viewed",
        "tactic": "Initial Access / Credential Access (MITRE ATT&CK TA0001 / TA0006)",
        "exploit_type": "Admin Panel Discovery",
        "summary": "The attacker loaded RADAR's fake 'Internal Operations Console' login page.",
        "why_template": "The actor navigated to {target} inside the honeypot sandbox.",
        "what_it_was_doing": "Hunting for exposed administrative interfaces to brute-force or exploit.",
        "benign_vs_malicious": "Active admin-panel probing.",
        "next_steps": ["Watch for a follow-up POST request in Honeypot Jail Session Replay showing which usernames/passwords they guess."],
    },
    "fake_admin_login_submit": {
        "title": "Attacker Submitted Credentials to Decoy Admin Login",
        "tactic": "Credential Access (MITRE ATT&CK TA0006)",
        "exploit_type": "Brute-Force / Default Password Guessing",
        "summary": "The attacker actively typed or scripted a username and password into the fake admin portal.",
        "why_template": "The actor sent a POST login attempt to {target} with captured credentials ({evidence}).",
        "what_it_was_doing": "Testing default credentials (like admin/admin, root/toor) or credential-stuffing lists to break into what they think is your admin console.",
        "benign_vs_malicious": "High-confidence active intrusion attempt.",
        "next_steps": ["Inspect the Captured Body column to see the exact password guesses used, and ban/report the IP."],
    },
    "fake_sql_backup": {
        "title": "Decoy SQL Database Dump Lure Hit",
        "tactic": "Collection / Exfiltration (MITRE ATT&CK TA0009)",
        "exploit_type": "Exposed Database Backup Harvesting",
        "summary": "The attacker tried to download a fake SQL database dump file.",
        "why_template": "The actor requested {target} inside the honeypot jail and received a truncated fake MySQL dump.",
        "what_it_was_doing": "Looking for forgotten database backups left in web directories to steal user tables and password hashes.",
        "benign_vs_malicious": "Active data-theft attempt.",
        "next_steps": ["Verify your real servers store database backups outside web-accessible folders."],
    },
    "fake_dir_index": {
        "title": "Decoy Endless Directory Tree Lure Hit",
        "tactic": "Discovery (MITRE ATT&CK TA0007)",
        "exploit_type": "Automated Crawler / Directory Indexing Trap",
        "summary": "The attacker followed links inside RADAR's fake Apache-style directory listing.",
        "why_template": "The actor browsed {target} inside the honeypot directory maze.",
        "what_it_was_doing": "Automated spiders crawl open directory indexes looking for archive_*.bak or users_*.csv files, wasting their time inside RADAR's deterministic maze.",
        "benign_vs_malicious": "Automated crawling / probing.",
        "next_steps": ["Monitor or tarpit/ban if the crawler continues hammering resources."],
    },
    "suricata_ids_alert": {
        "title": "Suricata Network IDS Signature Match",
        "tactic": "Network Intrusion Detection (Suricata EVE)",
        "exploit_type": "Deep Packet / Protocol Signature Match",
        "summary": "Suricata's packet inspection engine matched a known network attack or policy signature.",
        "why_template": "Suricata emitted an EVE JSON alert ({details}) involving {subject}.",
        "what_it_was_doing": "Unlike log-only rules, Suricata inspects raw L4-L7 network traffic (DNS, TLS, SMB, HTTP) for exploit signatures, malware C2 beacons, and protocol anomalies.",
        "benign_vs_malicious": "Check the signature category and destination; ET/Emerging Threats 'EXPLOIT' or 'MALWARE' alerts warrant immediate review.",
        "next_steps": [
            "Check the source and destination IPs in Network & LAN and Threat Radar.",
            "Inspect whether the targeted service is exposed on 0.0.0.0 or vulnerable.",
        ],
    },
}


def _fill_explanation(
    key: str,
    *,
    subject: str = "",
    target: str = "",
    user_agent: str = "",
    evidence: str = "",
    details: str = "",
    port: str = "",
) -> Dict[str, Any]:
    spec = THREAT_CATALOG.get(key)
    if not spec:
        return {
            "key": key,
            "title": key.replace("_", " ").title(),
            "tactic": "Security Telemetry",
            "exploit_type": key,
            "summary": details or f"RADAR flagged event category '{key}'.",
            "why_flagged": details or f"Matched detection rule '{key}' on {subject or target or 'target'}.",
            "what_it_was_doing": "RADAR observed activity outside normal baseline behavior.",
            "benign_vs_malicious": "Review the raw details and context to confirm whether this activity is authorized.",
            "next_steps": ["Inspect raw details and check recent events around this timestamp."],
        }

    ctx = {
        "subject": subject or "target",
        "target": target or subject or "(unknown target)",
        "user_agent": user_agent or "(missing)",
        "evidence": evidence or details or "(pattern match)",
        "details": details or "(no extra details)",
        "port": port or "?",
    }
    try:
        why = spec["why_template"].format(**ctx)
    except Exception:
        why = spec["why_template"]

    return {
        "key": key,
        "title": spec["title"],
        "tactic": spec["tactic"],
        "exploit_type": spec["exploit_type"],
        "summary": spec["summary"],
        "why_flagged": why,
        "what_it_was_doing": spec["what_it_was_doing"],
        "benign_vs_malicious": spec["benign_vs_malicious"],
        "next_steps": list(spec["next_steps"]),
    }


def _ip_investigation_actions(ip: str) -> List[Dict[str, Any]]:
    if not ip:
        return []
    return [
        {"label": "Kill-Chain Storyline", "action": "storyline", "target": ip, "safe_auto": True},
        {"label": "RDAP Lookup", "action": "rdap", "target": ip, "safe_auto": True},
        {"label": "Deep Device Profile", "action": "device_profile", "target": ip, "safe_auto": True},
        {"label": "Abuse Report", "action": "report", "target": ip, "safe_auto": False},
        {"label": "Jail IP", "action": "actor_action", "target": ip, "arg": "jail", "safe_auto": False},
        {"label": "Ban IP", "action": "actor_action", "target": ip, "arg": "ban", "safe_auto": False},
    ]


def explain_alert(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Return a plain-language educational breakdown for a `security_alerts` row."""
    cat = (alert.get("category") or "").strip()
    subj = str(alert.get("subject") or "")
    exp = _fill_explanation(
        cat,
        subject=subj,
        details=str(alert.get("details") or ""),
    )
    actions: List[Dict[str, Any]] = []
    if cat in ("new_lan_device", "gateway_mac_change"):
        ip_part = subj.split(" ", 1)[0].split("(", 1)[0].strip()
        if ip_part:
            actions.append({"label": "Nmap Service Scan", "action": "nmap", "target": ip_part, "safe_auto": True})
            actions.append({"label": "Deep Device Profile", "action": "device_profile", "target": ip_part, "safe_auto": True})
    elif cat.startswith("proc_"):
        actions.append({"label": "Open Process Forensics", "action": "tab", "target": "system", "safe_auto": False})
    elif cat.startswith("docker_"):
        actions.append({"label": "Open Docker & Logs", "action": "tab", "target": "docker", "safe_auto": False})
    if alert.get("id") and not alert.get("acked"):
        actions.append({"label": "Acknowledge Alert", "action": "ack_alert", "target": str(alert["id"]), "safe_auto": False})
    exp["actions"] = actions
    return exp


def explain_threat_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """Return a plain-language educational breakdown for a `threat_events` row."""
    cat = (event.get("category") or "").strip()
    method = str(event.get("method") or "GET")
    path = str(event.get("path") or "/")
    raw_sample = str(event.get("raw_sample") or event.get("details") or "")
    ua = str(event.get("user_agent") or "")
    ip = str(event.get("ip") or "")
    exp = _fill_explanation(
        cat,
        subject=ip,
        target=f"{method} {path}",
        user_agent=ua,
        evidence=raw_sample,
        details=str(event.get("details") or ""),
    )
    exp["payload_analysis"] = analyze_payload(raw_sample)
    exp["client_fingerprint"] = fingerprint_http_client(user_agent=ua)
    exp["actions"] = _ip_investigation_actions(ip)
    return exp


def explain_honeypot_hit(hit: Dict[str, Any]) -> Dict[str, Any]:
    """Return a plain-language educational breakdown for a `honeypot_logs` row."""
    lure = (hit.get("lure_hit") or "fake_dir_index").strip()
    method = str(hit.get("method") or "GET")
    path = str(hit.get("path") or "/")
    body = str(hit.get("body_sample") or "").strip()
    ip = str(hit.get("ip") or "")
    exp = _fill_explanation(
        lure,
        subject=ip,
        target=f"{method} {path}",
        evidence=body[:140] if body else f"{method} {path}",
        details=body[:180],
    )
    if body:
        exp["payload_analysis"] = analyze_payload(body)
    exp["actions"] = _ip_investigation_actions(ip)
    return exp


def explain_actor(actor: Dict[str, Any], recent_events: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Summarize why an IP actor is flagged, their tactics across tags, and next learning steps."""
    ip = str(actor.get("ip") or "")
    score = int(actor.get("score") or 0)
    status = str(actor.get("status") or "monitored")
    tags = [str(t) for t in (actor.get("tags") or [])]

    tag_exps = [_fill_explanation(t, subject=ip) for t in tags]
    titles = [e["title"] for e in tag_exps]
    tactics = list(dict.fromkeys(e["tactic"] for e in tag_exps))
    what_list = [e["what_it_was_doing"] for e in tag_exps[:3]]

    if status == "banned":
        status_note = f"Score {score} crossed the Ban threshold—RADAR considers this an active hostile actor."
    elif status == "jailed":
        status_note = f"Score {score} placed this IP in the Honeypot Jail—sensors feed it fake lures and record its moves."
    elif status == "tarpitted":
        status_note = f"Score {score} placed this IP in the Tarpit—responses are intentionally slowed down to stall automated bots."
    elif status == "allowlisted":
        status_note = "Explicitly allowlisted by the operator—protected from automated containment."
    else:
        status_note = f"Currently Monitored (score {score}); below automated containment thresholds."

    ev_preview = ""
    if recent_events:
        first = recent_events[0]
        ev_preview = f"Latest hit: {first.get('method', 'GET')} {first.get('path', '/')} ({first.get('category', '')})."

    next_steps: List[str] = []
    for e in tag_exps:
        for step in e["next_steps"]:
            if step not in next_steps:
                next_steps.append(step)
            if len(next_steps) >= 4:
                break
        if len(next_steps) >= 4:
            break

    return {
        "key": "actor_summary",
        "title": f"Actor {ip}: " + (", ".join(titles[:2]) if titles else "Manual / Tracked IP"),
        "tactic": " | ".join(tactics[:2]) if tactics else "Tracked Network Peer",
        "exploit_type": ", ".join(tags) if tags else status,
        "summary": (tag_exps[0]["summary"] if tag_exps else status_note),
        "why_flagged": f"{status_note} Triggered rules: {', '.join(tags) or 'manual operator action'}. {ev_preview}".strip(),
        "what_it_was_doing": " ".join(what_list) if what_list else status_note,
        "benign_vs_malicious": (
            tag_exps[0]["benign_vs_malicious"]
            if tag_exps
            else "Review socket connections or logs associated with this IP before keeping a permanent ban."
        ),
        "next_steps": next_steps or ["Use RDAP Lookup to see network ownership, or click Report to build an abuse packet."],
        "actions": _ip_investigation_actions(ip),
    }


def explain_process_anomaly(proc: Dict[str, Any]) -> Dict[str, Any]:
    """Explain flagged process anomalies (`deleted_binary`, `tmp_execution`, `suspicious_spawn`)."""
    flags = [str(f) for f in (proc.get("flags") or [])]
    primary = f"proc_{flags[0]}" if flags else "proc_suspicious_spawn"
    subject = f"{proc.get('name', 'process')} (PID {proc.get('pid', '?')}, parent={proc.get('parent_name') or 'unknown'})"
    details = f"flags=[{', '.join(flags)}], cmd={proc.get('cmdline', '')}"
    exp = _fill_explanation(primary, subject=subject, details=details)
    exp["actions"] = [{"label": "Open System & GPU", "action": "tab", "target": "system", "safe_auto": False}]
    return exp


def explain_docker_container(container: Dict[str, Any]) -> Dict[str, Any]:
    """Explain Docker container security posture flags."""
    flags = [str(f) for f in (container.get("security_flags") or [])]
    name = str(container.get("name") or container.get("id") or "container")
    if not flags:
        return {}
    first = flags[0]
    key = f"docker_{first}" if f"docker_{first}" in THREAT_CATALOG else "docker_posture_risk"
    exp = _fill_explanation(key, subject=name, details=", ".join(flags))
    actions: List[Dict[str, Any]] = []
    if container.get("image"):
        actions.append({"label": "Scan Image CVEs (Trivy)", "action": "trivy", "target": str(container["image"]), "safe_auto": True})
    if container.get("id"):
        actions.append({"label": "View Container Logs", "action": "docker_logs", "target": str(container["id"]), "arg": name, "safe_auto": False})
    exp["actions"] = actions
    return exp


def explain_socket_anomaly(conn: Dict[str, Any]) -> Dict[str, Any]:
    """Explain an unusual socket anomaly such as `unusual_port:4444`."""
    anom = str(conn.get("anomaly") or "")
    if not anom:
        return {}
    port = anom.split(":", 1)[1] if ":" in anom else str(conn.get("peer_port") or "?")
    peer_ip = str(conn.get("peer_ip") or "")
    subject = f"{conn.get('process') or 'unknown'} -> {peer_ip}:{port}"
    exp = _fill_explanation("unusual_outbound_port", subject=subject, port=port, details=anom)
    exp["actions"] = _ip_investigation_actions(peer_ip)
    return exp


def list_threat_guide() -> List[Dict[str, Any]]:
    """Return the complete educational catalog for interactive browsing."""
    guide: List[Dict[str, Any]] = []
    for key, spec in THREAT_CATALOG.items():
        guide.append(
            {
                "key": key,
                "title": spec["title"],
                "tactic": spec["tactic"],
                "exploit_type": spec["exploit_type"],
                "summary": spec["summary"],
                "what_it_was_doing": spec["what_it_was_doing"],
                "benign_vs_malicious": spec["benign_vs_malicious"],
                "next_steps": list(spec["next_steps"]),
            }
        )
    return guide


SERVICE_LIBRARY: List[Dict[str, str]] = [
    {
        "key": "system_gpu_telemetry",
        "name": "System & GPU Telemetry Collector",
        "what_it_does": "Collects per-core CPU, load averages, RAM/Swap, disk usage, hardware temperatures, network RX/TX throughput, and NVIDIA GPU metrics via nvidia-smi.",
        "how_to_use": "Open the System & GPU tab to view live sparklines, resource cards, and GPU compute processes.",
        "why_important": "Baseline resource telemetry reveals cryptominers, runaway builds, disk-full outages, and thermal throttling early.",
    },
    {
        "key": "process_forensics",
        "name": "Process & Thread Anomaly Forensics",
        "what_it_does": "Audits running processes and flags deleted binaries, executions from /tmp or /dev/shm, and suspicious child spawns (e.g., nginx or postgres spawning sh/curl/wget).",
        "how_to_use": "Review the Process Anomaly Alerts box on System & GPU and click Explain for MITRE context and next steps.",
        "why_important": "In-memory / deleted-binary execution and web-worker shell spawns are classic post-exploitation indicators.",
    },
    {
        "key": "docker_cve_posture",
        "name": "Docker Posture & Trivy CVE Scanner",
        "what_it_does": "Monitors container CPU/RAM/Net I/O, flags dangerous runtime configurations (privileged, docker.sock mount, host network), and scans images for CVEs via Trivy.",
        "how_to_use": "Open Docker & Logs to inspect posture badges, stream container logs, or click CVEs on any container.",
        "why_important": "A privileged container or mounted docker.sock gives an attacker inside the container root-equivalent control over the host.",
    },
    {
        "key": "network_lan_radar",
        "name": "Network & LAN 3D Topology Radar",
        "what_it_does": "Combines routing tables, ARP/neighbor tables, mDNS, SSDP, NetBIOS, OUI vendor lookup, Nmap service scans, and active sockets into an interactive 3D map.",
        "how_to_use": "Use Network & LAN scan buttons (Scan /24 LAN, ARP Scan, mDNS+SSDP, Probe Live, or All Scans Auto-Run) and click any node to inspect.",
        "why_important": "You cannot defend what you cannot see—spot rogue LAN devices, gateway ARP spoofing, exposed 0.0.0.0 ports, and unusual outbound C2 sockets.",
    },
    {
        "key": "device_protocol_fingerprinter",
        "name": "Deep Device & Protocol Fingerprinter",
        "what_it_does": "Probes SSH banners, HTTP headers/titles, TLS certificates, and SSDP XML descriptors, and translates open ports into plain-language 'Languages Spoken'.",
        "how_to_use": "Click Deep Profile on any node in the Network & LAN inspector or run Profile All Live.",
        "why_important": "Identifies exact hardware models, server software versions, and risky cleartext protocols (like unencrypted MQTT or RTSP).",
    },
    {
        "key": "web_threat_detector",
        "name": "Web Threat Detector & Canary Tripwires",
        "what_it_does": "Scores HTTP events from FastAPI, Express, or Nginx sensors for canary hits, scanner User-Agents, SQLi, XSS, SSRF, RCE/SSTI, path traversal, and 404/401 bursts.",
        "how_to_use": "Connect your web apps using the Website Bolt-Ons tab or click Simulate Attack Probe in Threat Radar & Jail.",
        "why_important": "Detects active reconnaissance and exploitation attempts across all your web stacks in real time.",
    },
    {
        "key": "payload_deobfuscator_storyline",
        "name": "Payload Deobfuscator & Kill-Chain Storyline",
        "what_it_does": "Iteratively decodes URL/HTML/Hex/Base64 obfuscation, annotates dangerous SQL/shell/template tokens, detects spoofed User-Agents, and builds a chronological storyline per IP.",
        "how_to_use": "Click Explain on any Threat Event or Storyline on any Tracked Actor.",
        "why_important": "Turns cryptic encoded attack strings into clear, teachable breakdowns of what the attacker tried to execute.",
    },
    {
        "key": "honeypot_jail_tarpit",
        "name": "Honeypot Jail & Async Tarpit",
        "what_it_does": "Feeds high-scoring attackers decoy .env honey-tokens, fake admin portals, and slow endless directory trees while recording every payload they send.",
        "how_to_use": "Keep Auto-Enforce enabled or manually click Jail / Tarpit on any actor in Threat Radar & Jail.",
        "why_important": "Wastes automated scanner time and captures attacker tools and credentials without risking your real apps.",
    },
    {
        "key": "nftables_containment",
        "name": "Safe nftables Containment & Allowlist Guard",
        "what_it_does": "Manages a dedicated inet radar_shield nftables table with TTL bans, starting in safe DRY-RUN mode and protecting loopback/allowlisted CIDRs from lockout.",
        "how_to_use": "Test rules in DRY-RUN mode first; arm live firewall drops with the Arm nftables Firewall toggle when ready.",
        "why_important": "Provides automated or one-click kernel-level packet drops with built-in safeguards against locking yourself out.",
    },
    {
        "key": "threat_intel_reporting",
        "name": "RDAP Intel & Abuse Reporting",
        "what_it_does": "Enriches public attacker IPs with reverse DNS, RDAP network/abuse contacts, and optional AbuseIPDB lookups, generating ready-to-send abuse packets.",
        "how_to_use": "Click RDAP or Report on any tracked actor.",
        "why_important": "Identifies whether traffic comes from a cloud host, residential ISP, or Tor/scanner network and streamlines abuse reporting.",
    },
]


def get_library_catalog() -> Dict[str, Any]:
    """Return the complete RADAR Library: services, protocols, OSS tools, and threat rules."""
    from backend.collectors.fingerprint import PROTOCOL_CATALOG
    from backend.collectors.oss_tools import get_oss_tools_status

    protocols = [{"port": port, **spec} for port, spec in PROTOCOL_CATALOG.items()]
    return {
        "services": SERVICE_LIBRARY,
        "protocols": protocols,
        "tools": get_oss_tools_status(),
        "threats": list_threat_guide(),
    }
