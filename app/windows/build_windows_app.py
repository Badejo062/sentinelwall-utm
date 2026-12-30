#!/usr/bin/env python3
"""Assemble the SentinelWall UTM Windows application staging tree.

Wave 2 (December 29, 2026): the Windows application is real. This
script copies the shared engine (``sentinelwall/`` + ``console/``)
and the Windows entry points committed in this folder
(``SentinelWall.cmd``, ``sentinelwall_launcher.py``,
``install_windows.ps1``, ``uninstall_windows.ps1``,
``AppxManifest.xml``, ``MSIX.md``, ``README.md``) into a staging
directory. ``install_windows.ps1`` then installs that tree
per-user (no admin) with a Startup-folder auto-start entry.

What this script does NOT do, honestly:

* It does not build an MSIX package — that needs ``makeappx.exe``
  from the Windows SDK on a Windows machine, plus the owner's
  Microsoft Partner Center identity values (see MSIX.md). The
  staged tree runs as-is once installed by the PowerShell script.
* It does not sign anything. Unsigned builds show the standard
  Windows SmartScreen prompt on first run until code signing
  exists (docs/DISTRIBUTION.md, DEC-08).
* It does not embed a Python runtime. The installed app runs on
  the machine's Python 3.11+ (pythonw.exe, no console window);
  the installer checks for it and explains in plain words if it
  is missing. Embedding a runtime is a packaging-step decision
  for the owner, not a silent default.

Usage:
    python3 app/windows/build_windows_app.py [--output DIR] [--dry-run]
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
DEFAULT_TARGET = HERE / "staging" / "SentinelWall"

PACKAGES = ("sentinelwall", "console")
WINDOWS_FILES = ("SentinelWall.cmd", "sentinelwall_launcher.py",
                 "install_windows.ps1", "uninstall_windows.ps1",
                 "AppxManifest.xml", "MSIX.md", "README.md")


def _version() -> str:
    sys.path.insert(0, str(ROOT))
    try:
        from sentinelwall import __version__

        return __version__
    finally:
        sys.path.pop(0)


def planned_actions(target: Path) -> list[str]:
    actions = [f"create staging directory {target}"]
    for pkg in PACKAGES:
        actions.append(f"copy {pkg}/ -> {target / pkg}/")
    for name in WINDOWS_FILES:
        actions.append(f"copy app/windows/{name} -> {target / name}")
    actions.append(f"write {target / 'VERSION.txt'}")
    actions.append(
        "no MSIX package is built by this script: packaging needs "
        "makeappx.exe (Windows SDK) on a Windows machine plus the "
        "owner's Partner Center identity values (see MSIX.md); the "
        "staged tree installs and runs via install_windows.ps1")
    actions.append(
        "no code signing: unsigned builds show the Windows "
        "SmartScreen prompt on first run (see docs/DISTRIBUTION.md)")
    return actions


def build(target: Path = DEFAULT_TARGET, dry_run: bool = False) -> Path:
    actions = planned_actions(target)
    if dry_run:
        for action in actions:
            print(f"dry-run: would {action}")
        return target
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    for pkg in PACKAGES:
        shutil.copytree(ROOT / pkg, target / pkg,
                        ignore=shutil.ignore_patterns("__pycache__"))
    for name in WINDOWS_FILES:
        shutil.copy2(HERE / name, target / name)
    (target / "VERSION.txt").write_text(
        f"SentinelWall UTM {_version()}\n"
        "Windows application (Wave 2): shared engine with the "
        "Windows platform layer (netsh advfirewall, netstat, "
        "ConsentStore watch, ClamAV + Defender status, WireGuard "
        "tunnel services).\n"
        "Install with install_windows.ps1 (per-user, no admin). "
        "MSIX packaging steps are in MSIX.md.\n")
    for action in actions:
        print(f"done: {action}")
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Assemble the SentinelWall UTM Windows app staging tree")
    parser.add_argument("--output", type=Path, default=DEFAULT_TARGET)
    parser.add_argument("--dry-run", action="store_true",
                        help="print the plan, change nothing")
    args = parser.parse_args(argv)
    target = build(args.output, dry_run=args.dry_run)
    if not args.dry_run:
        print(f"Staged: {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
