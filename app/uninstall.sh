#!/usr/bin/env bash
# SentinelWall UTM — remove the packaged app for the current user
# (DEC-05 packaging).
#
# Removes the LaunchAgent (stopping auto-start) and the installed
# .app. The data directory (device record, vault, logs) is KEPT by
# default — uninstalling an app should not silently destroy the
# quarantine vault or the audit trail. Pass --purge-data to remove
# the data directory too.
#
# Usage:
#   app/uninstall.sh [--dry-run] [--purge-data]
#
# Test/CI overrides: SW_APP_DIR, SW_LAUNCHAGENTS_DIR (as install.sh),
# SENTINELWALL_HOME (data directory, as the agent itself uses).
set -euo pipefail

DRY_RUN=0
PURGE=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --purge-data) PURGE=1 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

APP_DIR="${SW_APP_DIR:-$HOME/Applications}"
APP_DEST="$APP_DIR/SentinelWall.app"
LA_DIR="${SW_LAUNCHAGENTS_DIR:-$HOME/Library/LaunchAgents}"
PLIST_DEST="$LA_DIR/com.topebadejo.sentinelwall.plist"
if [ -n "${SENTINELWALL_HOME:-}" ]; then
  DATA_DIR="$SENTINELWALL_HOME"
elif [ "$(uname)" = "Darwin" ]; then
  DATA_DIR="$HOME/Library/Application Support/SentinelWall"
else
  DATA_DIR="$HOME/.sentinelwall"
fi

say() {
  if [ "$DRY_RUN" -eq 1 ]; then echo "[dry-run] $*"; else echo "$*"; fi
}
run() {
  if [ "$DRY_RUN" -eq 1 ]; then echo "[dry-run] $*"; else "$@"; fi
}

if command -v launchctl >/dev/null 2>&1; then
  run launchctl bootout "gui/$(id -u)/com.topebadejo.sentinelwall" || true
fi
say "Removing LaunchAgent $PLIST_DEST"
run rm -f "$PLIST_DEST"
say "Removing $APP_DEST"
run rm -rf "$APP_DEST"
if [ "$PURGE" -eq 1 ]; then
  say "Purging data directory $DATA_DIR (device record, vault, logs)"
  run rm -rf "$DATA_DIR"
else
  say "Data directory kept: $DATA_DIR (use --purge-data to remove it)."
fi
say "Uninstalled. SentinelWall will no longer start at login."
