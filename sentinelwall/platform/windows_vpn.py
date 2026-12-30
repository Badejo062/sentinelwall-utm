"""WireGuard for Windows detection (Wave 2).

The Windows WireGuard story differs from macOS/Linux in one way
that matters to sentinelwall/vpn.py:

- The official WireGuard for Windows installer puts `wg.exe` and
  `wireguard.exe` in C:\\Program Files\\WireGuard (not always on
  PATH for a per-user agent).
- There is NO `wg-quick` on Windows. Tunnels run as Windows
  services: `wireguard.exe /installtunnelservice <conf>` creates
  and starts the tunnel service for a configuration, and
  `wireguard.exe /uninstalltunnelservice <name>` stops and removes
  it. Both need an elevated prompt; nothing here runs them — this
  module only DETECTS the tools, and VpnManager surfaces refusals
  with the exact elevated command, as everywhere else in the app.

`wg show` output has the same format on Windows, so the existing
status parsing in sentinelwall/vpn.py works unchanged once wg.exe
is found.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

_PROGRAM_FILES = os.environ.get("ProgramFiles", r"C:\Program Files")

WIREGUARD_DIR = Path(_PROGRAM_FILES) / "WireGuard"
WG_PATHS = [WIREGUARD_DIR / "wg.exe"]
WIREGUARD_PATHS = [WIREGUARD_DIR / "wireguard.exe"]


def _first(which, exists, names: list[str],
           standard: list[Path]) -> str | None:
    for name in names:
        found = which(name)
        if found:
            return found
    for path in standard:
        if exists(path):
            return str(path)
    return None


def detect_tools(which=None, exists=None) -> dict:
    """Locate the WireGuard tools: PATH first, then the standard
    install directory. `which` / `exists` are injectable for tests."""
    which = which or shutil.which
    exists = exists or (lambda p: Path(p).exists())
    wg = _first(which, exists, ["wg", "wg.exe"], WG_PATHS)
    wireguard = _first(which, exists, ["wireguard", "wireguard.exe"],
                       WIREGUARD_PATHS)
    return {
        "wg": wg,
        "wireguard": wireguard,
        "wg_quick": None,  # does not exist on Windows — see docstring
        "installed": bool(wg or wireguard),
        "service_model": True,
    }
