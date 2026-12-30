"""Enforcement panel — is the protection actually switched ON?

Stage 2 (activation). Generating pf rules and running a sinkhole
process are not enforcement. This module detects the two real
enforcement facts and reports them honestly:

1. Firewall: does the live pf anchor (com.sentinelwall) actually
   hold rules right now? Read back with `pfctl -s rules` through the
   existing PfDriver. pf normalises rule syntax when it loads, so
   the check is "anchor loaded with N rules" vs "anchor empty" vs
   "cannot tell (pfctl unavailable)" — never a fake exact-match.
2. DNS: do the machine's configured resolvers include 127.0.0.1
   (the sinkhole)? Read from `scutil --dns` on macOS, resolv.conf
   elsewhere. Anything else is "not pointed at the sinkhole".

Both changes need administrator rights on the real machine. The
panel therefore doubles as the guided checklist: each step shows
its real state and, when a step is not done, the exact admin action
that completes it. Nothing here runs sudo or pretends a step is
done.
"""

from __future__ import annotations

import platform
import re
import subprocess
from pathlib import Path

from .pf import PfDriver, render_anchor_rules


def firewall_state(driver: PfDriver | None = None) -> dict:
    """Live pf anchor state from a real read-back."""
    driver = driver or PfDriver()
    if not driver.available():
        return {"state": "unknown",
                "detail": "pfctl is not available on this platform, so "
                          "the live firewall state cannot be read here. "
                          "On the Mac install this read-back is real.",
                "rule_count": None}
    live = driver.current_rules()
    if live is None:
        return {"state": "unknown",
                "detail": "pfctl could not read the anchor (it may need "
                          "admin rights to inspect). State not assumed.",
                "rule_count": None}
    rules = [ln for ln in live.splitlines()
             if ln.strip() and not ln.strip().startswith("#")]
    if not rules:
        return {"state": "not applied",
                "detail": "The com.sentinelwall anchor is loaded but "
                          "empty, or not loaded at all: no SentinelWall "
                          "firewall rules are enforcing right now.",
                "rule_count": 0}
    return {"state": "applied",
            "detail": f"The com.sentinelwall anchor holds {len(rules)} "
                      "live rule line(s).",
            "rule_count": len(rules)}


def _default_dns_probe() -> tuple[list[str], str]:
    """Return (resolver IPs, source description) from the real system."""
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


def build_checklist(config, policies, driver: PfDriver | None = None,
                    probe=None) -> dict:
    """The guided activation checklist with real per-step states."""
    anchor_path = Path(config.data_dir) / "sentinelwall.anchor"
    expected = render_anchor_rules(policies.to_pf_table_entries())
    anchor_exists = anchor_path.exists() and \
        bool(anchor_path.read_text().strip())
    fw = firewall_state(driver)
    dns = dns_state(probe)
    steps = [
        {"id": "rules-generated",
         "title": "Firewall rules generated from your policies",
         "done": anchor_exists,
         "detail": ("The anchor file exists and holds generated rules."
                    if anchor_exists else
                    "No anchor file yet — the agent writes it on its "
                    "next run."),
         "admin_step": None},
        {"id": "rules-applied",
         "title": "Firewall rules loaded into pf",
         "done": fw["state"] == "applied",
         "detail": fw["detail"],
         "admin_step": "In Terminal: sudo pfctl -a com.sentinelwall "
                       f"-f {anchor_path} (asks for your admin "
                       "password; SentinelWall never runs sudo itself)"},
        {"id": "dns-pointed",
         "title": "System DNS pointed at the sinkhole (127.0.0.1)",
         "done": dns["state"] == "pointed at sinkhole",
         "detail": dns["detail"],
         "admin_step": "System Settings → Network → your service → "
                       "Details → DNS → add 127.0.0.1 (or: sudo "
                       "networksetup -setdnsservers Wi-Fi 127.0.0.1)"},
        {"id": "sinkhole-port",
         "title": "Sinkhole listening on the standard DNS port (53)",
         "done": None,
         "detail": f"This build's sinkhole is configured for port "
                   f"{config.dns_port}. Port 53 is the standard DNS "
                   "port; binding it needs admin rights, so the "
                   "unprivileged port is the honest default until "
                   "the install step enables 53.",
         "admin_step": "Set SENTINELWALL_DNS_PORT=53 for the agent's "
                       "LaunchDaemon at install time (admin step)."},
    ]
    return {"steps": steps, "firewall": fw, "dns": dns,
            "expected_rules": expected}
