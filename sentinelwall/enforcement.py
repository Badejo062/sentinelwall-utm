"""Enforcement panel — is the protection actually switched ON?

Stage 2 (activation); Windows branches added in Wave 2. Generating
rules and running a sinkhole process are not enforcement. This
module detects the two real enforcement facts and reports them
honestly:

1. Firewall: do the live rules actually hold SentinelWall rules
   right now? Read back through the platform driver — `pfctl -s
   rules` on the com.sentinelwall anchor (macOS), `netsh advfirewall
   firewall show rule` on Windows. Both read-backs normalise what
   they return, so the check is "rules loaded (N)" vs "none loaded"
   vs "cannot tell (tool unavailable)" — never a fake exact-match.
2. DNS: do the machine's configured resolvers include 127.0.0.1
   (the sinkhole)? Read from `scutil --dns` on macOS, `ipconfig
   /all` on Windows, resolv.conf elsewhere. Anything else is "not
   pointed at the sinkhole".

Both changes need administrator rights on the real machine. The
panel therefore doubles as the guided checklist: each step shows
its real state and, when a step is not done, the exact admin action
that completes it. Nothing here runs sudo, elevates itself, or
pretends a step is done.
"""

from __future__ import annotations

import platform
import re
import subprocess
from pathlib import Path

from . import platform as sw_platform
from .pf import PfDriver


def firewall_state(driver=None) -> dict:
    """Live firewall state from a real read-back, via the platform
    driver (pf on macOS, netsh on Windows)."""
    driver = driver or sw_platform.firewall_driver()
    windows = getattr(driver, "KIND", "pf") == "windows-firewall"
    if not driver.available():
        if windows:
            return {"state": "unknown",
                    "detail": "netsh is not available here, so the "
                              "live Windows Firewall state cannot be "
                              "read. On the Windows install this "
                              "read-back is real.",
                    "rule_count": None}
        return {"state": "unknown",
                "detail": "pfctl is not available on this platform, so "
                          "the live firewall state cannot be read here. "
                          "On the Mac install this read-back is real.",
                "rule_count": None}
    live = driver.current_rules()
    if live is None:
        tool = "netsh" if windows else "pfctl"
        what = "Windows Firewall" if windows else "the anchor"
        return {"state": "unknown",
                "detail": f"{tool} could not read {what} (it may need "
                          "admin rights to inspect). State not assumed.",
                "rule_count": None}
    rules = [ln for ln in live.splitlines()
             if ln.strip() and not ln.strip().startswith("#")]
    if not rules:
        if windows:
            return {"state": "not applied",
                    "detail": "No SentinelWall rules are present in "
                              "Windows Firewall right now: the "
                              "generated netsh rules have not been "
                              "loaded, so nothing is enforcing.",
                    "rule_count": 0}
        return {"state": "not applied",
                "detail": "The com.sentinelwall anchor is loaded but "
                          "empty, or not loaded at all: no SentinelWall "
                          "firewall rules are enforcing right now.",
                "rule_count": 0}
    if windows:
        return {"state": "applied",
                "detail": f"Windows Firewall holds {len(rules)} "
                          "SentinelWall rule line(s), read back "
                          "with netsh.",
                "rule_count": len(rules)}
    return {"state": "applied",
            "detail": f"The com.sentinelwall anchor holds {len(rules)} "
                      "live rule line(s).",
            "rule_count": len(rules)}


def _default_dns_probe() -> tuple[list[str], str]:
    """Return (resolver IPs, source description) from the real system."""
    if sw_platform.is_windows():
        from .platform import windows_dns

        return windows_dns.dns_probe()
    if platform.system() == "Darwin":
        try:
            proc = subprocess.run(["scutil", "--dns"], capture_output=True,
                                  text=True, timeout=10)
            servers = re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)",
                                 proc.stdout or "")
            return servers, "scutil --dns"
        except (OSError, subprocess.SubprocessError):
            return [], "scutil --dns (unavailable)"
    resolv = Path("/etc/resolv.conf")
    try:
        servers = re.findall(r"^nameserver\s+(\S+)",
                             resolv.read_text(), re.M)
        return servers, "/etc/resolv.conf"
    except OSError:
        return [], "/etc/resolv.conf (unreadable)"


def dns_state(probe=None) -> dict:
    """Does the system resolver point at the local sinkhole?"""
    servers, source = (probe or _default_dns_probe)()
    if not servers:
        return {"state": "unknown", "servers": [],
                "detail": f"No resolvers could be read from {source}; "
                          "DNS state not assumed."}
    if "127.0.0.1" in servers:
        return {"state": "pointed at sinkhole", "servers": servers,
                "detail": f"Resolvers from {source} include 127.0.0.1 — "
                          "queries reach the SentinelWall sinkhole."}
    return {"state": "not pointed at sinkhole", "servers": servers,
            "detail": f"Resolvers from {source} are "
                      f"{', '.join(servers)} — DNS queries bypass the "
                      "sinkhole until 127.0.0.1 is set as the DNS "
                      "server for the active network service."}


def build_checklist(config, policies, driver=None,
                    probe=None, platform_name: str | None = None) -> dict:
    """The guided activation checklist with real per-step states.
    Wording and admin steps follow the platform (sentinelwall.
    platform); the step ids are the same on every platform."""
    windows = sw_platform.is_windows(platform_name)
    anchor_path = Path(config.data_dir) / \
        sw_platform.firewall_artifact_name(platform_name)
    expected = sw_platform.render_firewall_preview(policies, platform_name)
    anchor_exists = anchor_path.exists() and \
        bool(anchor_path.read_text().strip())
    fw = firewall_state(driver)
    dns = dns_state(probe)
    if windows:
        generated_detail = (
            "The entries file exists and holds generated rules."
            if anchor_exists else
            "No entries file yet — the agent writes it on its "
            "next run.")
        applied_title = "Firewall rules loaded into Windows Firewall"
        applied_step = ("Open an ELEVATED Command Prompt (right-click "
                        "→ Run as administrator) and run the netsh "
                        "commands in the preview below — they start "
                        "with: netsh advfirewall firewall add rule "
                        f"name=\"...\" (the entries live in "
                        f"{anchor_path}; SentinelWall never elevates "
                        "itself)")
        dns_step = ("Settings → Network & internet → your adapter → "
                    "Hardware properties → DNS server assignment → "
                    "Edit → Manual → set 127.0.0.1 (or, elevated: "
                    "netsh interface ip set dns name=\"Wi-Fi\" "
                    "static 127.0.0.1)")
        port_step = ("Set SENTINELWALL_DNS_PORT=53 in the agent's "
                     "startup entry at install time (admin step).")
    else:
        generated_detail = (
            "The anchor file exists and holds generated rules."
            if anchor_exists else
            "No anchor file yet — the agent writes it on its "
            "next run.")
        applied_title = "Firewall rules loaded into pf"
        applied_step = ("In Terminal: sudo pfctl -a com.sentinelwall "
                        f"-f {anchor_path} (asks for your admin "
                        "password; SentinelWall never runs sudo itself)")
        dns_step = ("System Settings → Network → your service → "
                    "Details → DNS → add 127.0.0.1 (or: sudo "
                    "networksetup -setdnsservers Wi-Fi 127.0.0.1)")
        port_step = ("Set SENTINELWALL_DNS_PORT=53 for the agent's "
                     "LaunchDaemon at install time (admin step).")
    steps = [
        {"id": "rules-generated",
         "title": "Firewall rules generated from your policies",
         "done": anchor_exists,
         "detail": generated_detail,
         "admin_step": None},
        {"id": "rules-applied",
         "title": applied_title,
         "done": fw["state"] == "applied",
         "detail": fw["detail"],
         "admin_step": applied_step},
        {"id": "dns-pointed",
         "title": "System DNS pointed at the sinkhole (127.0.0.1)",
         "done": dns["state"] == "pointed at sinkhole",
         "detail": dns["detail"],
         "admin_step": dns_step},
        {"id": "sinkhole-port",
         "title": "Sinkhole listening on the standard DNS port (53)",
         "done": None,
         "detail": f"This build's sinkhole is configured for port "
                   f"{config.dns_port}. Port 53 is the standard DNS "
                   "port; binding it needs admin rights, so the "
                   "unprivileged port is the honest default until "
                   "the install step enables 53.",
         "admin_step": port_step},
    ]
    return {"steps": steps, "firewall": fw, "dns": dns,
            "expected_rules": expected}
