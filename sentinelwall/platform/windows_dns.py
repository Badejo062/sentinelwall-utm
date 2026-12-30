"""Windows DNS resolver probe — `ipconfig /all` (Wave 2).

The Windows counterpart of the macOS `scutil --dns` read in
sentinelwall/enforcement.py: it answers "which DNS servers is this
machine actually using?" from the real system configuration, so
the enforcement panel can tell whether queries reach the local
sinkhole. Parsing is a pure function of the ipconfig text and is
fixture-tested; the live read shells out to ipconfig only on the
machine itself.
"""

from __future__ import annotations

import re
import subprocess

_DNS_LINE = re.compile(r"DNS Servers[^:]*:\s*(\S+)")
_IPV4_LINE = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s*$")


def parse_ipconfig(text: str) -> list[str]:
    """DNS server addresses from `ipconfig /all` output, in order,
    de-duplicated. The first server sits on the 'DNS Servers' line;
    any further servers for the same adapter appear as indented
    continuation lines and are collected too."""
    servers: list[str] = []
    in_dns_block = False
    for line in (text or "").splitlines():
        match = _DNS_LINE.search(line)
        if match:
            in_dns_block = True
            value = match.group(1)
            if value not in servers:
                servers.append(value)
            continue
        if in_dns_block:
            cont = _IPV4_LINE.match(line)
            if cont:
                if cont.group(1) not in servers:
                    servers.append(cont.group(1))
                continue
            in_dns_block = False
    return servers


def _default_run(argv: list[str]) -> str | None:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout if proc.returncode == 0 else None


def dns_probe(run=None) -> tuple[list[str], str]:
    """(resolver IPs, source description) from the real system —
    the same contract as enforcement's macOS probe."""
    run = run or _default_run
    text = run(["ipconfig", "/all"])
    if text is None:
        return [], "ipconfig /all (unavailable)"
    return parse_ipconfig(text), "ipconfig /all"
