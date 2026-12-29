"""macOS pf firewall driver — anchor management.

Design (build plan §2.1): SentinelWall owns ONE pf anchor,
``com.sentinelwall``, loaded from its own anchor file. Apple's base
pf.conf is never edited. On the real install, a LaunchDaemon re-applies
the anchor at boot and the agent self-checks for drift on heartbeat.

Safety model in this codebase:
- Rule GENERATION is pure and unit-tested.
- APPLYING shells out to pfctl only when (a) the platform is macOS,
  (b) pfctl exists, and (c) the caller passes apply=True with root.
  Everywhere else the driver runs in DRY-RUN mode and reports the exact
  commands it *would* run. Nothing in this module ever assumes root.
"""

from __future__ import annotations

import platform
import shutil
import subprocess
from dataclasses import dataclass, field

ANCHOR_NAME = "com.sentinelwall"
TABLE_NAME = "sentinelwall_block"


def render_anchor_rules(blocked_entries: set[str]) -> str:
    """Render the anchor file content for a set of blocked IPs/domains.

    pf syntax used:
        table <sentinelwall_block> { ... }
        block drop in  quick from <sentinelwall_block> to any
        block drop out quick from any to <sentinelwall_block>
    """
    lines = [
        "# SentinelWall UTM anchor — generated file, do not hand-edit.",
        "# Unified Threat Management — endpoint firewall rules.",
    ]
    entries = sorted(blocked_entries)
    if entries:
        body = ",\n    ".join(entries)
        lines.append(f"table <{TABLE_NAME}> {{ \\\n    {body} }}")
        lines.append(f"block drop in quick from <{TABLE_NAME}> to any")
        lines.append(f"block drop out quick from any to <{TABLE_NAME}>")
    else:
        lines.append("# (no block entries currently)")
    return "\n".join(lines) + "\n"


def build_pfctl_commands(anchor_file: str) -> list[list[str]]:
    """The exact commands an apply would run (shown in dry-run too)."""
    return [
        ["pfctl", "-a", ANCHOR_NAME, "-f", anchor_file],
        ["pfctl", "-a", ANCHOR_NAME, "-s", "rules"],
    ]


@dataclass
class ApplyResult:
    applied: bool
    dry_run: bool
    commands: list[list[str]] = field(default_factory=list)
    output: str = ""
    reason: str = ""


class PfDriver:
    def __init__(self):
        self.is_macos = platform.system() == "Darwin"
        self.pfctl = shutil.which("pfctl")

    def available(self) -> bool:
        return self.is_macos and self.pfctl is not None

    def apply(self, anchor_file: str, apply: bool = False) -> ApplyResult:
        cmds = build_pfctl_commands(anchor_file)
        if not apply:
            return ApplyResult(
                applied=False, dry_run=True, commands=cmds,
                reason="dry-run: rules generated but not loaded "
                       "(apply on the Mac install, with admin, only).")
        if not self.available():
            return ApplyResult(
                applied=False, dry_run=True, commands=cmds,
                reason="pfctl not available on this platform; "
                       "anchor file generated only.")
        outputs = []
        for cmd in cmds:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=15)
            outputs.append(proc.stdout + proc.stderr)
            if proc.returncode != 0:
                return ApplyResult(applied=False, dry_run=False,
                                   commands=cmds,
                                   output="\n".join(outputs),
                                   reason=f"pfctl exited {proc.returncode}")
        return ApplyResult(applied=True, dry_run=False, commands=cmds,
                           output="\n".join(outputs))

    def current_rules(self) -> str | None:
        """Read back the live anchor (drift check). None when unavailable."""
        if not self.available():
            return None
        proc = subprocess.run(
            [self.pfctl, "-a", ANCHOR_NAME, "-s", "rules"],
            capture_output=True, text=True, timeout=15)
        return proc.stdout if proc.returncode == 0 else None
