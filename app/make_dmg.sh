#!/usr/bin/env bash
# SentinelWall UTM — package the built app as a drag-to-install
# disk image (Stage 6, distribution readiness).
#
# Produces app/SentinelWall.dmg containing the app and a shortcut
# to the Applications folder, so installing reads as:
#   open the .dmg → drag SentinelWall into Applications →
#   open the app → sign in (first run enrolls the computer).
#
# Usage:
#   app/make_dmg.sh [--dry-run] [--output FILE]
#
# --dry-run prints every action and writes nothing.
# The image is UNSIGNED and NOT notarized: macOS will still show
# the one-time "unidentified developer" step on first open until
# the owner enrolls in the Apple Developer Program and this build
# is Developer ID signed + notarized (see docs/DISTRIBUTION.md).
# hdiutil exists only on macOS, so a real build runs on a Mac; a
# dry run works anywhere.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP="$ROOT/app/SentinelWall.app"
DMG="$ROOT/app/SentinelWall.dmg"
STAGE=""
DRY_RUN=0

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --output) DMG="$2"; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

say() {
  if [ "$DRY_RUN" -eq 1 ]; then echo "[dry-run] $*"; else echo "$*"; fi
}
run() {
  if [ "$DRY_RUN" -eq 1 ]; then echo "[dry-run] $*"; else "$@"; fi
}

say "Packaging SentinelWall as a disk image: $DMG"
say "Anyone receiving it installs in three steps: open the image, drag SentinelWall into Applications, open the app and sign in."

if [ ! -d "$APP" ]; then
  say "The app is not built yet; building it first."
  if [ "$DRY_RUN" -eq 1 ]; then
    "$ROOT/app/build_app.sh" --dry-run
  else
    "$ROOT/app/build_app.sh"
  fi
fi

if [ "$DRY_RUN" -eq 0 ] && ! command -v hdiutil >/dev/null 2>&1; then
  echo "hdiutil is only available on macOS — run this script on a Mac to create the image." >&2
  exit 1
fi

if [ "$DRY_RUN" -eq 1 ]; then
  STAGE="/tmp/sentinelwall-dmg-stage"
else
  STAGE="$(mktemp -d)"
fi
run mkdir -p "$STAGE"
run cp -R "$APP" "$STAGE/SentinelWall.app"
run ln -s /Applications "$STAGE/Applications"
run rm -f "$DMG"
run hdiutil create -volname "SentinelWall UTM" -srcfolder "$STAGE" \
  -ov -format UDZO "$DMG"
if [ "$DRY_RUN" -eq 0 ]; then
  rm -rf "$STAGE"
fi
say "Done: $DMG"
say "Note: this image is not Apple-notarized yet, so the first open still needs right-click → Open. See docs/DISTRIBUTION.md for what removes that step."
