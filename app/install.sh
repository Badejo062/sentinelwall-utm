#!/usr/bin/env bash
# SentinelWall UTM — install the packaged app for the current user
# (DEC-05 packaging).
#
#   1. Builds app/SentinelWall.app if it has not been built.
#   2. Copies it to ~/Applications/SentinelWall.app.
#   3. Writes the per-user LaunchAgent (auto-start at login,
#      background operation) and loads it with launchctl when
#      launchctl is available.
#
# Usage:
#   app/install.sh [--dry-run]
#
# --dry-run prints every action and writes nothing.
# Test/CI overrides: SW_APP_DIR (default ~/Applications),
# SW_LAUNCHAGENTS_DIR (default ~/Library/LaunchAgents),
# SW_LOG_DIR (default ~/Library/Logs/SentinelWall).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DRY_RUN=0
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1

APP_SRC="$ROOT/app/SentinelWall.app"
APP_DIR="${SW_APP_DIR:-$HOME/Applications}"
APP_DEST="$APP_DIR/SentinelWall.app"
LA_DIR="${SW_LAUNCHAGENTS_DIR:-$HOME/Library/LaunchAgents}"
PLIST_DEST="$LA_DIR/com.topebadejo.sentinelwall.plist"
LOG_DIR="${SW_LOG_DIR:-$HOME/Library/Logs/SentinelWall}"
RESOURCES="$APP_DEST/Contents/Resources"
PYTHON="/usr/bin/python3"
[ -x "$PYTHON" ] || PYTHON="$(command -v python3)"

say() {
  if [ "$DRY_RUN" -eq 1 ]; then echo "[dry-run] $*"; else echo "$*"; fi
}
run() {
  if [ "$DRY_RUN" -eq 1 ]; then echo "[dry-run] $*"; else "$@"; fi
}

say "This installs SentinelWall on this Mac for your user account only. No administrator password is needed."

if [ ! -d "$APP_SRC" ]; then
  say "App bundle not built yet; building it first."
  if [ "$DRY_RUN" -eq 1 ]; then
    "$ROOT/app/build_app.sh" --dry-run
  else
    "$ROOT/app/build_app.sh"
  fi
fi

say "Installing SentinelWall.app to $APP_DEST"
run mkdir -p "$APP_DIR" "$LA_DIR" "$LOG_DIR"
run rm -rf "$APP_DEST"
run cp -R "$APP_SRC" "$APP_DEST"

say "Writing LaunchAgent to $PLIST_DEST"
if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] render LaunchAgent template with PYTHON=$PYTHON RESOURCES=$RESOURCES LOG_DIR=$LOG_DIR -> $PLIST_DEST"
else
  sed -e "s|__PYTHON__|$PYTHON|g" \
      -e "s|__RESOURCES__|$RESOURCES|g" \
      -e "s|__LOG_DIR__|$LOG_DIR|g" \
      "$ROOT/app/launchagent/com.topebadejo.sentinelwall.plist" > "$PLIST_DEST"
fi

if command -v launchctl >/dev/null 2>&1; then
  run launchctl bootout "gui/$(id -u)/com.topebadejo.sentinelwall" || true
  run launchctl bootstrap "gui/$(id -u)" "$PLIST_DEST"
  say "LaunchAgent loaded: the agent starts at login and stays running."
else
  say "launchctl not available on this machine; LaunchAgent file written but not loaded."
fi
say "Installed. Next step: open SentinelWall from your Applications folder."
say "The very first time, right-click the app and choose Open (macOS asks once, because the app is not Apple-notarized yet). After that, a normal double-click works, and SentinelWall starts by itself every time you log in."
