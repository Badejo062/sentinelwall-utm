#!/usr/bin/env bash
# SentinelWall UTM — build the macOS app bundle (DEC-05 packaging).
#
# Assembles app/SentinelWall.app from the bundle template plus the
# repo source (sentinelwall/ + console/ copied into Contents/Resources).
# No binaries are produced or committed: the bundle is a folder of
# text (Python source, shell launcher, plist) assembled on demand.
#
# Usage:
#   app/build_app.sh [--dry-run] [--output DIR]
#
# --dry-run prints every action and writes nothing.
# If `codesign` is available (macOS), the bundle gets an ad-hoc
# signature (identity "-"). Ad-hoc signing is NOT Apple Developer ID
# signing and NOT notarization; the first-open right-click step still
# applies and is documented in README.md.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TEMPLATE="$ROOT/app/template"
OUT="$ROOT/app/SentinelWall.app"
DRY_RUN=0

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --output) OUT="$2"; shift ;;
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

say "Building SentinelWall.app at $OUT"
run rm -rf "$OUT"
run mkdir -p "$OUT/Contents/MacOS" "$OUT/Contents/Resources"
run cp "$TEMPLATE/Contents/Info.plist" "$OUT/Contents/Info.plist"
run cp "$TEMPLATE/Contents/MacOS/SentinelWall" "$OUT/Contents/MacOS/SentinelWall"
run chmod +x "$OUT/Contents/MacOS/SentinelWall"
# Copy the engine and console source into Resources, without caches.
if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] copy sentinelwall/ and console/ into $OUT/Contents/Resources (excluding __pycache__)"
else
  cp -R "$ROOT/sentinelwall" "$OUT/Contents/Resources/sentinelwall"
  cp -R "$ROOT/console" "$OUT/Contents/Resources/console"
  find "$OUT/Contents/Resources" -name "__pycache__" -type d -prune -exec rm -rf {} +
fi
if command -v codesign >/dev/null 2>&1; then
  run codesign --force --deep --sign - "$OUT"
  say "Ad-hoc signed (not Developer ID, not notarized)."
else
  say "codesign not available on this machine; bundle left unsigned."
fi
say "Done: $OUT"
say "Next step: run app/install.sh to put it in your Applications folder, or app/make_dmg.sh to package it as a drag-to-install disk image."
