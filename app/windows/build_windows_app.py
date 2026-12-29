#!/usr/bin/env python3
"""SentinelWall UTM — Windows packaging GROUNDWORK (DEC-05).

Wave 2 builds the Windows agent as an application from the start.
This script is the packaging groundwork only: it assembles the same
source layout the macOS bundle uses (sentinelwall/ + console/ beside
a launcher) into a staging folder, so the layout, file inventory, and
launcher contract are settled before the Windows agent lands.

It does NOT produce a finished Windows app or installer. Producing
one needs, in Wave 2: a Windows Python runtime story (embedded
Python or a freezer), an installer builder (Inno Setup or NSIS),
and the Windows agent engines themselves (Windows Firewall driver,
Defender status, MachineGuid enrollment — the enrollment module
already reads MachineGuid). Nothing here claims otherwise.

Usage:
    python3 app/windows/build_windows_app.py [--dry-run] [--output DIR]

Default output: app/windows/staging/SentinelWall/
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

LAUNCHER_CMD = """@echo off
rem SentinelWall UTM - Windows launcher (groundwork, Wave 2 completes it).
rem Starts agent + console via the Python launcher and opens the
rem console window, exactly like the macOS bundle executable.
setlocal
set "HERE=%~dp0"
set "PYTHONPATH=%HERE%;%PYTHONPATH%"
set "SENTINELWALL_APP_ROOT=%HERE%"
python -m sentinelwall.launcher
endlocal
"""


def planned_actions(out: Path) -> list[str]:
    return [
        f"create staging folder {out}",
        f"copy sentinelwall/ -> {out / 'sentinelwall'}",
        f"copy console/ -> {out / 'console'}",
        f"write launcher {out / 'SentinelWall.cmd'}",
        f"write version marker {out / 'VERSION.txt'}",
    ]


def copy_tree(src: Path, dst: Path) -> None:
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true",
                        help="print the actions; write nothing")
    parser.add_argument("--output", type=Path, default=None,
                        help="staging folder (default: app/windows/staging/SentinelWall)")
    args = parser.parse_args(argv)
    out = args.output or (ROOT / "app" / "windows" / "staging" / "SentinelWall")

    if args.dry_run:
        for action in planned_actions(out):
            print(f"[dry-run] {action}")
        print("[dry-run] no installer is built by this groundwork script.")
        return 0

    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    copy_tree(ROOT / "sentinelwall", out / "sentinelwall")
    copy_tree(ROOT / "console", out / "console")
    (out / "SentinelWall.cmd").write_text(LAUNCHER_CMD)
    from sentinelwall import __version__  # noqa: E402
    (out / "VERSION.txt").write_text(
        f"SentinelWall UTM {__version__} — Windows packaging groundwork "
        f"(DEC-05). Not an installer; see app/windows/README.md.\n")
    print(f"Staged Windows app layout at {out}")
    print("Groundwork only: no installer was built. Wave 2 adds the "
          "Windows agent, a Python runtime, and an installer builder.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
