"""Windows Firewall driver — netsh advfirewall (Wave 2).

The Windows counterpart of the macOS pf driver (sentinelwall/pf.py),
behind the same interface: rule GENERATION is pure and unit-tested;
APPLYING shells out to `netsh advfirewall` only when (a) the platform
is Windows, (b) netsh exists, and (c) the caller passes apply=True.
Everywhere else the driver runs in DRY-RUN mode and reports the exact
commands it *would* run. Changing Windows Firewall rules needs an
elevated (administrator) prompt; this module never elevates itself
and never assumes admin — a refusal is reported, not hidden.

One honest platform difference: pf tables accept hostnames (pf
resolves them at load time); `netsh advfirewall` remoteip accepts
only IP addresses, ranges, and subnets. Hostname block entries are
therefore NOT turned into netsh rules — on Windows they are enforced
by the DNS sinkhole, and the generated script says so in comments
rather than pretending a rule exists.
"""

from __future__ import annotations

import ipaddress
import shutil
import subprocess
import sys
from pathlib import Path

from ..pf import ApplyResult

RULE_PREFIX = "SentinelWall UTM Block"


def rule_name(direction: str, entry: str) -> str:
    return f"{RULE_PREFIX} {direction} {entry}"


def is_ip_entry(entry: str) -> bool:
    """True when netsh remoteip can use this entry: a single IP, a
    CIDR subnet, or an ip-ip range. Hostnames return False."""
    entry = entry.strip()
    if not entry:
        return False
    try:
        ipaddress.ip_network(entry, strict=False)
        return True
    except ValueError:
        pass
    if "-" in entry:
        lo, _, hi = entry.partition("-")
        try:
            ipaddress.ip_address(lo.strip())
            ipaddress.ip_address(hi.strip())
            return True
        except ValueError:
            return False
    return False


def skipped_entries(entries) -> list[str]:
    """Entries netsh cannot express (hostnames). On Windows these are
    enforced by the DNS sinkhole instead of the firewall."""
    return sorted(e for e in entries if not is_ip_entry(e))


def build_netsh_add_commands(entries) -> list[list[str]]:
    """add-rule commands for every IP entry, inbound and outbound."""
    cmds: list[list[str]] = []
    for entry in sorted(e for e in entries if is_ip_entry(e)):
        for direction, dir_arg in (("In", "in"), ("Out", "out")):
            cmds.append([
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name(direction, entry)}",
                f"dir={dir_arg}", "action=block",
                f"remoteip={entry}",
            ])
    return cmds


def build_netsh_delete_commands(entries) -> list[list[str]]:
    """delete-rule commands for every IP entry, inbound and outbound.
    Apply runs these first (ignoring failures) so re-applying is
    idempotent instead of stacking duplicate rules."""
    cmds: list[list[str]] = []
    for entry in sorted(e for e in entries if is_ip_entry(e)):
        for direction in ("In", "Out"):
            cmds.append([
                "netsh", "advfirewall", "firewall", "delete", "rule",
                f"name={rule_name(direction, entry)}",
            ])
    return cmds


def build_netsh_commands(entries) -> list[list[str]]:
    """The full apply sequence: delete (idempotence), then add."""
    return build_netsh_delete_commands(entries) + \
        build_netsh_add_commands(entries)


def render_entries_file(entries) -> str:
    """The Windows firewall artifact the agent writes: one block
    entry per line, '#' comments allowed. Hostnames are listed too —
    the driver sorts out which lines netsh can use, and reports the
    rest as sinkhole-enforced."""
    lines = [
        "# SentinelWall UTM — Windows firewall block entries.",
        "# Generated file, do not hand-edit. One entry per line.",
        "# IP entries become Windows Firewall rules (netsh); hostname",
        "# entries are enforced by the DNS sinkhole (netsh cannot",
        "# block by hostname).",
    ]
    lines.extend(sorted(entries))
    return "\n".join(lines) + "\n"


def parse_entries(text: str) -> list[str]:
    """Entries from an artifact file: non-empty, non-comment lines."""
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def render_netsh_script(entries) -> str:
    """A human-readable preview of the exact commands an apply runs,
    as text the owner can read (and paste into an elevated prompt)."""
    entries = list(entries)
    lines = [
        "# SentinelWall UTM — Windows Firewall rules (generated, do",
        "# not hand-edit). Run from an ELEVATED Command Prompt: rule",
        "# changes need administrator rights, and SentinelWall never",
        "# elevates itself.",
    ]
    skipped = skipped_entries(entries)
    if skipped:
        lines.append("#")
        lines.append("# These hostname entries are NOT netsh rules — "
                     "netsh cannot")
        lines.append("# block by hostname. The DNS sinkhole enforces "
                     "them:")
        for entry in skipped:
            lines.append(f"#   {entry}")
    cmds = build_netsh_commands(entries)
    if cmds:
        for cmd in cmds:
            lines.append(" ".join(_script_part(p) for p in cmd))
    else:
        lines.append("# (no IP block entries currently)")
    return "\n".join(lines) + "\n"


def _script_part(part: str) -> str:
    """Quote a command part for display in the text script: the
    name= value contains spaces and needs quotes; the rest does not."""
    if part.startswith("name="):
        return f'name="{part[5:]}"'
    return part


def parse_netsh_show(text: str) -> list[dict]:
    """Parse `netsh advfirewall firewall show rule name=all` output
    into rule records: {name, enabled, direction, action, remoteip}.
    Records are delimited by their "Rule Name:" line (netsh prints
    the name, then a dashed separator, then the fields — so records
    must be grouped by name line, not by the separator). Only rules
    whose name starts with the SentinelWall prefix are returned —
    the read-back answers "are OUR rules loaded?"."""
    rules: list[dict] = []
    fields: dict[str, str] | None = None
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        if key == "rule name":
            if fields is not None:
                rules.append(fields)
            fields = {"rule name": value.strip()}
        elif fields is not None:
            fields[key] = value.strip()
    if fields is not None:
        rules.append(fields)
    out: list[dict] = []
    for fields in rules:
        name = fields.get("rule name", "")
        if not name.startswith(RULE_PREFIX):
            continue
        out.append({
            "name": name,
            "enabled": fields.get("enabled", ""),
            "direction": fields.get("direction", ""),
            "action": fields.get("action", ""),
            # netsh labels the field "RemoteIP" in most locales and
            # "Remote IP" in others; accept either.
            "remoteip": fields.get("remoteip",
                                   fields.get("remote ip", "")),
        })
    return out


def _default_run(argv: list[str], timeout: int = 30):
    return subprocess.run(argv, capture_output=True, text=True,
                          timeout=timeout)


class WinFirewallDriver:
    """Same contract as PfDriver: available() / apply() / current_rules()."""

    KIND = "windows-firewall"

    def __init__(self, run=None, which=None, is_windows: bool | None = None):
        self._run = run or _default_run
        self._which = which or shutil.which
        self.is_windows = (sys.platform.startswith("win")
                           if is_windows is None else is_windows)
        self.netsh = self._which("netsh") or self._which("netsh.exe")

    def available(self) -> bool:
        return self.is_windows and self.netsh is not None

    def apply(self, artifact_file: str, apply: bool = False) -> ApplyResult:
        try:
            entries = parse_entries(Path(artifact_file).read_text())
        except OSError:
            entries = []
        cmds = build_netsh_commands(entries)
        skipped = skipped_entries(entries)
        skip_note = (
            f" {len(skipped)} hostname entr"
            f"{'y is' if len(skipped) == 1 else 'ies are'} enforced by "
            "the DNS sinkhole instead (netsh cannot block by hostname)."
            if skipped else "")
        if not apply:
            return ApplyResult(
                applied=False, dry_run=True, commands=cmds,
                reason="dry-run: rules generated but not loaded "
                       "(apply on the Windows install, from an "
                       "elevated prompt, only)." + skip_note)
        if not self.available():
            return ApplyResult(
                applied=False, dry_run=True, commands=cmds,
                reason="netsh is not available on this platform; "
                       "entries file generated only." + skip_note)
        outputs: list[str] = []
        deletes = build_netsh_delete_commands(entries)
        adds = build_netsh_add_commands(entries)
        # Deletes first: a missing rule is expected, never fatal.
        for cmd in deletes:
            try:
                proc = self._run(cmd)
                outputs.append((proc.stdout or "") + (proc.stderr or ""))
            except (OSError, subprocess.SubprocessError) as exc:
                outputs.append(str(exc))
        for cmd in adds:
            try:
                proc = self._run(cmd)
            except (OSError, subprocess.SubprocessError) as exc:
                return ApplyResult(applied=False, dry_run=False,
                                   commands=cmds,
                                   output="\n".join(outputs),
                                   reason=f"netsh failed to run: {exc}")
            outputs.append((proc.stdout or "") + (proc.stderr or ""))
            if proc.returncode != 0:
                return ApplyResult(
                    applied=False, dry_run=False, commands=cmds,
                    output="\n".join(outputs),
                    reason=f"netsh exited {proc.returncode} — rule "
                           "changes need an elevated (administrator) "
                           "prompt; SentinelWall never elevates itself.")
        return ApplyResult(applied=True, dry_run=False, commands=cmds,
                           output="\n".join(outputs))

    def current_rules(self) -> str | None:
        """Read back the live SentinelWall rules, one line per rule.
        None when the state cannot be read (never assumed)."""
        if not self.available():
            return None
        try:
            proc = self._run([self.netsh, "advfirewall", "firewall",
                              "show", "rule", "name=all"], timeout=60)
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode != 0:
            return None
        rules = parse_netsh_show(proc.stdout or "")
        return "\n".join(
            f"Rule Name: {r['name']} | Enabled: {r['enabled']} | "
            f"Direction: {r['direction']} | Action: {r['action']} | "
            f"RemoteIP: {r['remoteip']}" for r in rules)
