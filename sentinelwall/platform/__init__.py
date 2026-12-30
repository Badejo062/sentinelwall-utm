"""Platform layer — one interface, per-platform engines (Wave 2).

Wave 1 was built on the owner's MacBook, and its engines call macOS
tools directly (pf, lsof, TCC, ioreg). Wave 2 adds Windows as an
application from the start (DEC-05) under the dual-platform parity
gate (DEC-02). This package is where the split lives:

- Every platform-specific capability has ONE interface, defined by
  the macOS implementation that shipped first (PfDriver,
  connmon.Connection/snapshot, the tcc module's
  current_grants/diff_grants/status, ClamAv).
- Each platform provides its implementation behind that interface:
  macOS uses the original modules untouched; Windows uses the
  windows_* modules in this package (netsh, netstat, ConsentStore,
  Defender, MachineGuid).
- Callers (agent, console, enforcement) ask THIS package for the
  engine and never name a platform tool themselves.

Platform selection reads sys.platform at call time ("windows",
"macos", or "linux"). Linux takes the macOS-shaped code path (pf
preview, lsof, TCC module reporting unavailable) — the same
behavior the build/test environment has always had. Every function
accepts an explicit platform name so tests can exercise the Windows
implementations on any host with recorded fixtures.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from .. import connmon, tcc
from ..av import ClamAv
from ..pf import PfDriver, render_anchor_rules
from . import windows_connmon, windows_firewall, windows_privacy
from .windows_av import WindowsAv
from .windows_firewall import WinFirewallDriver

__all__ = [
    "current", "is_windows", "is_macos", "data_dir",
    "firewall_driver", "render_firewall_rules", "render_firewall_preview",
    "firewall_artifact_name", "connection_snapshot",
    "permission_watch", "av_engine",
]


def current(name: str | None = None) -> str:
    """The platform key: "windows", "macos", or "linux"."""
    if name:
        return name
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def is_windows(name: str | None = None) -> bool:
    return current(name) == "windows"


def is_macos(name: str | None = None) -> bool:
    return current(name) == "macos"


def data_dir(name: str | None = None) -> Path:
    """Where the agent's data lives, per platform convention:
    macOS — ~/Library/Application Support/SentinelWall
    Windows — %LOCALAPPDATA%\\SentinelWall (per-user app data;
              the app itself installs under %LOCALAPPDATA%\\Programs)
    elsewhere — ~/.sentinelwall
    """
    name = current(name)
    if name == "macos":
        return Path.home() / "Library" / "Application Support" / "SentinelWall"
    if name == "windows":
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "SentinelWall"
        return Path.home() / "AppData" / "Local" / "SentinelWall"
    return Path.home() / ".sentinelwall"


# ---------------------------------------------------------------------------
# Firewall
# ---------------------------------------------------------------------------

def firewall_driver(name: str | None = None):
    """PfDriver on macOS/Linux, WinFirewallDriver on Windows —
    same available()/apply()/current_rules() contract."""
    if is_windows(name):
        return WinFirewallDriver()
    return PfDriver()


def render_firewall_rules(policies, name: str | None = None) -> str:
    """The firewall artifact content for a policy set: the pf
    anchor text, or the Windows entries file the netsh driver reads."""
    entries = policies.to_pf_table_entries()
    if is_windows(name):
        return windows_firewall.render_entries_file(entries)
    return render_anchor_rules(entries)


def render_firewall_preview(policies, name: str | None = None) -> str:
    """The human-readable preview of what an apply would load:
    pf anchor text, or the netsh command script on Windows."""
    entries = policies.to_pf_table_entries()
    if is_windows(name):
        return windows_firewall.render_netsh_script(entries)
    return render_anchor_rules(entries)


def firewall_artifact_name(name: str | None = None) -> str:
    if is_windows(name):
        return "sentinelwall.netsh.txt"
    return "sentinelwall.anchor"


# ---------------------------------------------------------------------------
# Connections
# ---------------------------------------------------------------------------

def connection_snapshot(name: str | None = None) -> list:
    """A list of connmon.Connection records, from lsof (macOS/Linux)
    or netstat + tasklist (Windows). Same record shape either way."""
    if is_windows(name):
        return windows_connmon.snapshot()
    return connmon.snapshot()


# ---------------------------------------------------------------------------
# Permission watch (TCC on macOS, ConsentStore on Windows)
# ---------------------------------------------------------------------------

def permission_watch(name: str | None = None):
    """The platform permission-watch module. Both implementations
    expose LABEL, UNAVAILABLE_REASON, REVOKE_GUIDANCE,
    current_grants(), diff_grants(), and status() with the same
    contracts."""
    if is_windows(name):
        return windows_privacy
    return tcc


# ---------------------------------------------------------------------------
# Antivirus
# ---------------------------------------------------------------------------

def av_engine(name: str | None = None):
    """ClamAv on macOS/Linux; WindowsAv (ClamAV for Windows +
    Defender status) on Windows. Same scan/status interface."""
    if is_windows(name):
        return WindowsAv()
    return ClamAv()
