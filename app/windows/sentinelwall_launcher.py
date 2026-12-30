"""SentinelWall UTM — Windows no-console launcher entry point.

This file is installed next to the engine (sentinelwall/ and
console/) by build_windows_app.py / install_windows.ps1 and is run
by SentinelWall.cmd under pythonw.exe, so no console window ever
appears. It puts the application root on sys.path and hands off to
the same first-run launcher the Mac app uses (sentinelwall.
launcher): first run opens the sign-in/enrollment screen, later
runs just make sure the agent and console are up and open the
console window.

Under pythonw.exe, sys.executable IS pythonw.exe, so the agent and
console the launcher spawns are windowless too.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parent
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))
os.environ.setdefault("SENTINELWALL_APP_ROOT", str(APP_ROOT))


def main() -> int:
    from sentinelwall.launcher import main as launcher_main

    return launcher_main()


if __name__ == "__main__":
    raise SystemExit(main())
