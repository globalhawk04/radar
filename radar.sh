#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

HOST="127.0.0.1"
PORT="8765"
OPEN_BROWSER=1
RUN_CHECK=0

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
    -h|--help)
      cat <<'EOF'
RADAR - Local System, Network & Web Defense Portal

Usage: ./radar.sh [options]
  --host <ip>      Bind address (default: 127.0.0.1)
  --port <port>    Bind port (default: 8765)
  --no-browser     Do not open the browser automatically
  --check          Run test suite and exit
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

if [[ ! -d "$VENV_DIR" ]]; then
  echo "[radar] Creating virtual environment..."
  if command -v uv >/dev/null 2>&1; then
    uv venv "$VENV_DIR" --python python3
  else
    python3 -m venv "$VENV_DIR"
  fi
fi

# Install dependencies if marker is missing or requirements changed
REQ_HASH_FILE="$VENV_DIR/.req_hash"
CUR_HASH="$(sha256sum "$ROOT_DIR/requirements.txt" | awk '{print $1}')"
OLD_HASH=""
if [[ -f "$REQ_HASH_FILE" ]]; then
  OLD_HASH="$(cat "$REQ_HASH_FILE")"
fi

if [[ "$CUR_HASH" != "$OLD_HASH" ]]; then
  echo "[radar] Installing Python dependencies..."
  if command -v uv >/dev/null 2>&1; then
    uv pip install --python "$VENV_DIR/bin/python" -r "$ROOT_DIR/requirements.txt"
  else
    "$VENV_DIR/bin/pip" install --upgrade pip -q
    "$VENV_DIR/bin/pip" install -r "$ROOT_DIR/requirements.txt"
  fi
  echo "$CUR_HASH" > "$REQ_HASH_FILE"
fi

if [[ "$RUN_CHECK" -eq 1 ]]; then
  echo "[radar] Running pytest verification..."
  exec "$VENV_DIR/bin/python" -m pytest -q
fi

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

if [[ "$OPEN_BROWSER" -eq 1 ]] && command -v xdg-open >/dev/null 2>&1; then
  (
    sleep 1.2
    xdg-open "$URL" >/dev/null 2>&1 || true
  ) &
fi

export RADAR_HOST="$HOST"
export RADAR_PORT="$PORT"
export RADAR_TOKEN
exec "$VENV_DIR/bin/python" -m uvicorn backend.app:app --host "$HOST" --port "$PORT" --log-level info
