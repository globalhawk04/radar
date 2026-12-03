#!/usr/bin/env bash
# Install the external scanning / capture tools RADAR drives.
#
# Called automatically by ./radar.sh on startup (only does work when a tool
# is missing), and can be run directly:
#
#   ./install-tools.sh            install anything missing
#   ./install-tools.sh --force    retry tools that failed on an earlier run
#   ./install-tools.sh --status   just print what is / isn't installed
#
# Everything is best-effort: a tool that has no package on this distro
# (e.g. zeek on most distros) is reported and skipped, never fatal.
set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOCAL_BIN="$ROOT_DIR/.tools/bin"
STATE_FILE="$ROOT_DIR/.tools/attempted"
export PATH="$LOCAL_BIN:$PATH"

FORCE=0
STATUS_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    --status) STATUS_ONLY=1 ;;
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 1 ;;
  esac
done

log()  { echo "[radar-tools] $*"; }
warn() { echo "[radar-tools] WARNING: $*" >&2; }

# ---------------------------------------------------------------------------
# Package manager detection
# ---------------------------------------------------------------------------
PM=""
for c in apt-get dnf yum pacman zypper apk; do
  if command -v "$c" >/dev/null 2>&1; then PM="$c"; break; fi
done
[[ "$PM" == "yum" ]] && PM="dnf_yum"

# Tool binary -> package name for the detected package manager.
# Empty string = no distro package (handled by a fallback or just reported).
pkg_for() {
  local tool="$1"
  case "$PM:$tool" in
    *:nmap)              echo nmap ;;
    *:arp-scan)          echo arp-scan ;;
    *:tcpdump)           echo tcpdump ;;
    *:openssl)           echo openssl ;;
    *:suricata)          echo suricata ;;
    *:yara)              echo yara ;;
    *:p0f)               echo p0f ;;
    *:trivy)             echo trivy ;;
    *:zeek)              echo zeek ;;

    apt-get:avahi-browse|zypper:avahi-browse)   echo avahi-utils ;;
    dnf*:avahi-browse)                          echo avahi-tools ;;
    pacman:avahi-browse|apk:avahi-browse)       echo avahi ;;
    apk:avahi-resolve)                          echo avahi-tools ;;
    apt-get:avahi-resolve|zypper:avahi-resolve) echo avahi-utils ;;
    dnf*:avahi-resolve)                         echo avahi-tools ;;
    pacman:avahi-resolve)                       echo avahi ;;

    apt-get:tshark)                     echo tshark ;;
    dnf*:tshark|pacman:tshark)          echo wireshark-cli ;;
    zypper:tshark|apk:tshark)           echo wireshark ;;

    apt-get:dig)                        echo dnsutils ;;
    dnf*:dig|zypper:dig)                echo bind-utils ;;
    pacman:dig|apk:dig)                 echo bind-tools ;;

    apt-get:tracepath|dnf*:tracepath|pacman:tracepath|zypper:tracepath) echo iputils ;;
    apk:tracepath)                      echo iputils-tracepath ;;

    *:iw)                               echo iw ;;
    apt-get:iwgetid|zypper:iwgetid)     echo wireless-tools ;;
    dnf*:iwgetid)                       echo wireless-tools ;;
    pacman:iwgetid|apk:iwgetid)         echo wireless_tools ;;

    apt-get:getcap)                     echo libcap2-bin ;;
    dnf*:getcap|pacman:getcap|zypper:getcap) echo libcap ;;
    apk:getcap)                         echo libcap-utils ;;
    *) echo "" ;;
  esac
}

# Everything RADAR's backend looks up with shutil.which() for scanning.
TOOLS=(nmap arp-scan tcpdump tshark openssl avahi-browse avahi-resolve dig tracepath iw iwgetid getcap trivy suricata zeek yara p0f)

have() { command -v "$1" >/dev/null 2>&1; }

missing_tools() {
  local t
  for t in "${TOOLS[@]}"; do
    # getcap often lives in /usr/sbin, which may not be on a user's PATH.
    if [[ "$t" == "getcap" ]] && [[ -x /usr/sbin/getcap || -x /sbin/getcap ]]; then continue; fi
    have "$t" || echo "$t"
  done
}

print_status() {
  local t
  for t in "${TOOLS[@]}"; do
    if have "$t"; then printf '  %-14s ok   (%s)\n' "$t" "$(command -v "$t")"
    else printf '  %-14s MISSING\n' "$t"; fi
  done
}

if [[ "$STATUS_ONLY" -eq 1 ]]; then print_status; exit 0; fi

mapfile -t MISSING < <(missing_tools)
if [[ ${#MISSING[@]} -eq 0 ]]; then
  exit 0
fi

# Don't nag on every launch about tools we already tried and couldn't get.
mkdir -p "$ROOT_DIR/.tools"
if [[ "$FORCE" -eq 0 && -f "$STATE_FILE" ]]; then
  NEW=()
  for t in "${MISSING[@]}"; do grep -qx "$t" "$STATE_FILE" || NEW+=("$t"); done
  if [[ ${#NEW[@]} -eq 0 ]]; then
    log "Unavailable on this host (skipped, retry with ./install-tools.sh --force): ${MISSING[*]}"
    exit 0
  fi
  MISSING=("${NEW[@]}")
fi

log "Missing scan tools: ${MISSING[*]}"

# ---------------------------------------------------------------------------
# Privilege: root, passwordless sudo, or an interactive sudo prompt.
# ---------------------------------------------------------------------------
# PRIV=0 means system packages can't be installed this run; we still do the
# root-free steps (trivy) but don't record anything as "attempted".
SUDO=""
PRIV=1
if [[ "$(id -u)" -ne 0 ]]; then
  if ! have sudo; then
    warn "not root and sudo is unavailable; install manually: ${MISSING[*]}"
    PRIV=0
  elif sudo -n true 2>/dev/null; then
    SUDO="sudo"
  elif [[ -t 0 ]]; then
    log "Administrator password needed to install system packages (Ctrl+C to skip)."
    if sudo -v; then SUDO="sudo"; else warn "sudo authentication failed; skipping system packages."; PRIV=0; fi
  else
    warn "no TTY for a sudo prompt; run ./install-tools.sh in a terminal to install system packages."
    PRIV=0
  fi
fi

pm_install() {
  local pkg="$1"
  case "$PM" in
    apt-get) $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$pkg" ;;
    dnf)     $SUDO dnf install -y -q "$pkg" ;;
    dnf_yum) $SUDO yum install -y -q "$pkg" ;;
    pacman)  $SUDO pacman -S --needed --noconfirm "$pkg" ;;
    zypper)  $SUDO zypper --non-interactive install "$pkg" ;;
    apk)     $SUDO apk add "$pkg" ;;
    *)       return 1 ;;
  esac
}

if [[ "$PRIV" -eq 0 ]]; then
  :
elif [[ -z "$PM" ]]; then
  warn "no supported package manager found (apt/dnf/yum/pacman/zypper/apk)."
else
  if [[ "$PM" == "apt-get" ]]; then
    log "Refreshing apt package index..."
    $SUDO apt-get update -q >/dev/null || warn "apt-get update failed; continuing."
    # tshark asks whether non-root users may capture; answer non-interactively.
    echo "wireshark-common wireshark-common/install-setuid boolean false" | $SUDO debconf-set-selections 2>/dev/null || true
  fi

  # Install each package separately so one unavailable package (zeek,
  # suricata on Arch, ...) doesn't abort the whole batch.
  declare -A DONE_PKGS=()
  for t in "${MISSING[@]}"; do
    pkg="$(pkg_for "$t")"
    [[ -z "$pkg" || -n "${DONE_PKGS[$pkg]:-}" ]] && continue
    DONE_PKGS[$pkg]=1
    log "Installing $pkg (for $t)..."
    if ! pm_install "$pkg" >/dev/null 2>&1; then
      log "  $pkg is not available from $PM."
    fi
  done
fi

# Trivy is not packaged on most distros: fall back to Aqua Security's
# official installer (verifies release checksums), into a project-local
# bin dir so no root is needed. radar.sh puts .tools/bin on PATH.
if ! have trivy && have curl; then
  log "Installing trivy into .tools/bin via the official installer..."
  mkdir -p "$LOCAL_BIN"
  if ! curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
       | sh -s -- -b "$LOCAL_BIN" >/dev/null 2>&1; then
    log "  trivy install failed (offline?)."
  fi
fi

# nmap needs raw sockets for OS fingerprinting / UDP / SYN scans. Grant
# that capability to the nmap binary alone (what the dashboard's
# "needs raw-socket permission" hint asks for) so RADAR runs unprivileged.
if have nmap && [[ "$PRIV" -eq 1 ]]; then
  NMAP_BIN="$(readlink -f "$(command -v nmap)")"
  GETCAP="$(command -v getcap || echo /usr/sbin/getcap)"
  SETCAP="$(command -v setcap || echo /usr/sbin/setcap)"
  if [[ -x "$SETCAP" ]] && ! "$GETCAP" "$NMAP_BIN" 2>/dev/null | grep -q cap_net_raw; then
    log "Granting nmap raw-socket capability (OS/UDP scans without root)..."
    $SUDO "$SETCAP" cap_net_raw,cap_net_admin,cap_net_bind_service+eip "$NMAP_BIN" \
      || warn "setcap on nmap failed; OS/UDP scan profiles will stay disabled."
  fi
fi

# Record what we attempted that is still missing, so later launches skip it.
mapfile -t STILL < <(missing_tools)
if [[ "$PRIV" -eq 1 ]]; then
  printf '%s\n' "${STILL[@]}" > "$STATE_FILE"
fi
if [[ ${#STILL[@]} -gt 0 ]]; then
  warn "still unavailable after install: ${STILL[*]}"
  for t in "${STILL[@]}"; do
    case "$t" in
      zeek)     warn "  zeek: see https://zeek.org/get-zeek/ (OBS repos for most distros)" ;;
      suricata) warn "  suricata: see https://suricata.io/download/" ;;
      trivy)    warn "  trivy: see https://trivy.dev/latest/getting-started/installation/" ;;
    esac
  done
else
  log "All scan tools installed."
fi
exit 0
