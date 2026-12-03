#!/usr/bin/env bash
# Build a portable, self-contained RADAR archive.
#
# The goal: download the result to *any* Linux machine, extract it, and
# have `./radar.sh` (or `bash radar.sh`) work with no other setup beyond a
# system python3. It deliberately ships no virtualenv, no compiled
# artifacts, and no machine-specific state (auth token, sqlite db) — those
# are all generated fresh on first run on the target device.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

NAME="radar"
STAMP="$(date +%Y%m%d)"
OUT_DIR="$ROOT_DIR/dist"
STAGE_DIR="$(mktemp -d)"
PKG_DIR_NAME="${NAME}"
PKG_DIR="$STAGE_DIR/$PKG_DIR_NAME"
ARCHIVE="$OUT_DIR/${NAME}-${STAMP}.tar.gz"

trap 'rm -rf "$STAGE_DIR"' EXIT

echo "[package] Staging a clean copy..."
mkdir -p "$OUT_DIR" "$PKG_DIR"

# Copy everything except build/runtime artifacts and this script's own output.
rsync -a \
  --exclude ".venv/" \
  --exclude ".tools/" \
  --exclude "venv/" \
  --exclude "__pycache__/" \
  --exclude "*.pyc" \
  --exclude ".pytest_cache/" \
  --exclude ".radar_token" \
  --exclude "data/radar.db" \
  --exclude "data/radar.db-shm" \
  --exclude "data/radar.db-wal" \
  --exclude "dist/" \
  --exclude ".git/" \
  ./ "$PKG_DIR/"

# Make sure the launcher is executable regardless of the host filesystem's
# current bit for it — this is what actually gets baked into the tarball.
chmod +x "$PKG_DIR/radar.sh"
[[ -f "$PKG_DIR/package.sh" ]] && chmod +x "$PKG_DIR/package.sh"

echo "[package] Writing $ARCHIVE ..."
# GNU tar preserves unix permissions (including the +x bit) reliably across
# machines; zip does not do this consistently when created/extracted by
# non-unix tools, which is what silently strips +x on download sites.
tar \
  --owner=0 --group=0 --numeric-owner \
  -C "$STAGE_DIR" \
  -czf "$ARCHIVE" \
  "$PKG_DIR_NAME"

sha256sum "$ARCHIVE" | tee "$ARCHIVE.sha256"

echo ""
echo "[package] Done: $ARCHIVE"
echo "[package] On the target device:"
echo "    tar xzf $(basename "$ARCHIVE")"
echo "    cd $PKG_DIR_NAME"
echo "    ./radar.sh            # or: bash radar.sh  (works even if +x was stripped)"
