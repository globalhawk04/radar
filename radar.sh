#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

HOST="127.0.0.1"
PORT="8765"
OPEN_BROWSER=1
RUN_CHECK=0
INSTALL_TOOLS=1
TOOLS_FORCE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)
      HOST="$2"
      shift 2
      ;;
    --port)
      PORT="$2"
      shift 2
      ;;
    --no-browser)
      OPEN_BROWSER=0
      shift
      ;;
    --check)
      RUN_CHECK=1
      shift
      ;;
    --skip-tools)
      INSTALL_TOOLS=0
      shift
      ;;
    --install-tools)
      TOOLS_FORCE="--force"
      shift
      ;;
    -h|--help)
      cat <<'EOF'
RADAR - Local System, Network & Web Defense Portal

Usage: ./radar.sh [options]
  --host <ip>      Bind address (default: 127.0.0.1)
  --port <port>    Bind port (default: 8765)
  --no-browser     Do not open the browser automatically
  --check          Run test suite and exit
  --skip-tools     Don't check for / install system scan tools (nmap, tshark, ...)
  --install-tools  Retry installing scan tools that failed on an earlier run
  -h, --help       Show this help
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

VENV_DIR="$ROOT_DIR/.venv"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[radar] ERROR: python3 was not found on this system. Install Python 3.9+ and re-run." >&2
  exit 1
fi

if [[ ! -d "$VENV_DIR" ]]; then
  echo "[radar] Creating virtual environment..."
  if command -v uv >/dev/null 2>&1; then
    uv venv "$VENV_DIR" --python python3
  elif ! python3 -m venv "$VENV_DIR" 2>/tmp/radar_venv_err.$$; then
    cat /tmp/radar_venv_err.$$ >&2
    rm -f /tmp/radar_venv_err.$$
    echo "[radar] ERROR: could not create a virtualenv. On Debian/Ubuntu try: sudo apt install python3-venv" >&2
    exit 1
  fi
  rm -f /tmp/radar_venv_err.$$
fi

PIP="$VENV_DIR/bin/pip"
PYBIN="$VENV_DIR/bin/python"

# Install dependencies if marker is missing or requirements changed.
# yara-python has no prebuilt wheel on every Python version/distro and needs
# a C compiler + Python headers to build from source. It's optional at
# runtime (RADAR falls back to the `yara` CLI binary), so its install must
# never abort the rest of the setup.
REQ_HASH_FILE="$VENV_DIR/.req_hash"
CUR_HASH="$(sha256sum "$ROOT_DIR/requirements.txt" | awk '{print $1}')"
OLD_HASH=""
if [[ -f "$REQ_HASH_FILE" ]]; then
  OLD_HASH="$(cat "$REQ_HASH_FILE")"
fi

if [[ "$CUR_HASH" != "$OLD_HASH" ]]; then
  echo "[radar] Installing Python dependencies..."
  CORE_REQ_FILE="$VENV_DIR/.core_requirements.txt"
  grep -v '^yara-python' "$ROOT_DIR/requirements.txt" > "$CORE_REQ_FILE"
  YARA_SPEC="$(grep '^yara-python' "$ROOT_DIR/requirements.txt" || true)"

  if command -v uv >/dev/null 2>&1; then
    uv pip install --python "$PYBIN" -r "$CORE_REQ_FILE"
    if [[ -n "$YARA_SPEC" ]] && ! uv pip install --python "$PYBIN" "$YARA_SPEC"; then
      echo "[radar] WARNING: yara-python could not be built (missing compiler/Python headers?)." >&2
      echo "[radar]          Continuing without it. Install the 'yara' CLI package for scan support instead." >&2
    fi
  else
    "$PIP" install --upgrade pip -q
    "$PIP" install -r "$CORE_REQ_FILE"
    if [[ -n "$YARA_SPEC" ]] && ! "$PIP" install "$YARA_SPEC"; then
      echo "[radar] WARNING: yara-python could not be built (missing compiler/Python headers?)." >&2
      echo "[radar]          Continuing without it. Install the 'yara' CLI package for scan support instead." >&2
    fi
  fi
  rm -f "$CORE_REQ_FILE"
  echo "$CUR_HASH" > "$REQ_HASH_FILE"
fi

if [[ "$RUN_CHECK" -eq 1 ]]; then
  echo "[radar] Running pytest verification..."
  exec "$VENV_DIR/bin/python" -m pytest -q
fi

# System scan tools (nmap, arp-scan, tshark, trivy, ...). Only does work when
# something is missing; asks for sudo once. Never blocks startup on failure.
if [[ "$INSTALL_TOOLS" -eq 1 ]]; then
  bash "$ROOT_DIR/install-tools.sh" $TOOLS_FORCE || echo "[radar] WARNING: tool install step failed; continuing." >&2
fi
# Project-local tools (e.g. trivy installed without root) must be visible to the backend.
export PATH="$ROOT_DIR/.tools/bin:$PATH"

TOKEN_FILE="$ROOT_DIR/.radar_token"
if [[ ! -f "$TOKEN_FILE" ]]; then
  "$VENV_DIR/bin/python" -c "import secrets; print(secrets.token_urlsafe(32))" > "$TOKEN_FILE"
  chmod 600 "$TOKEN_FILE"
fi
RADAR_TOKEN="$(tr -d '[:space:]' < "$TOKEN_FILE")"

if [[ "$HOST" != "127.0.0.1" && "$HOST" != "::1" && "$HOST" != "localhost" ]]; then
  echo "[radar] WARNING: Binding to non-loopback address ($HOST). Ensure firewall/VPN protection is active!"
fi

URL="http://${HOST}:${PORT}/?token=${RADAR_TOKEN}"
echo "[radar] Launching RADAR Control Plane on http://${HOST}:${PORT}"
echo "[radar] Auth token stored in $TOKEN_FILE (chmod 600)"

OPENER=""
for candidate in xdg-open open gio gnome-open kde-open; do
  if command -v "$candidate" >/dev/null 2>&1; then
    OPENER="$candidate"
    break
  fi
done

if [[ "$OPEN_BROWSER" -eq 1 && -n "$OPENER" ]]; then
  (
    sleep 1.2
    "$OPENER" "$URL" >/dev/null 2>&1 || true
  ) &
fi

export RADAR_HOST="$HOST"
export RADAR_PORT="$PORT"
export RADAR_TOKEN
exec "$VENV_DIR/bin/python" -m uvicorn backend.app:app --host "$HOST" --port "$PORT" --log-level info
