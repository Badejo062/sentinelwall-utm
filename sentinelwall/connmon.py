"""Connection monitor — polls `lsof -i -n -P` (macOS/Linux) snapshots:
process ↔ remote IP:port ↔ state. Enough for RAT-relay detection,
beaconing and scan patterns at endpoint scale (build plan §2.1).

Windows parity (Wave 2) uses Get-NetTCPConnection with the same
Connection record shape.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass


@dataclass
class Connection:
    process: str
    pid: int
    user: str
    local: str
    remote_ip: str
    remote_port: int
    state: str

    @property
    def remote(self) -> str:
        return f"{self.remote_ip}:{self.remote_port}"


# lsof line: COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME
# NAME e.g. "192.168.1.5:52311->142.250.72.14:443 (ESTABLISHED)"
_LSOF_NAME = re.compile(
    r"^(?P<local>\S+)->(?P<rip>\d{1,3}(?:\.\d{1,3}){3}):(?P<rport>\d+)"
    r"(?:\s+\((?P<state>[A-Z_]+)\))?$"
)


def parse_lsof(text: str) -> list[Connection]:
    conns: list[Connection] = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        name = " ".join(parts[8:])
        m = _LSOF_NAME.match(name)
        if not m:
            continue
        try:
            pid = int(parts[1])
        except ValueError:
            continue
        conns.append(Connection(
            process=parts[0], pid=pid, user=parts[2],
            local=m.group("local"), remote_ip=m.group("rip"),
            remote_port=int(m.group("rport")),
            state=m.group("state") or ""))
    return conns


def snapshot() -> list[Connection]:
    """Take a live snapshot. Returns [] when lsof is unavailable."""
    try:
        proc = subprocess.run(
            ["lsof", "-i", "-n", "-P"],
            capture_output=True, text=True, timeout=20)
        return parse_lsof(proc.stdout)
    except (OSError, subprocess.SubprocessError):
        return []


def detect_port_scan(conns: list[Connection], threshold: int = 20) -> list[str]:
    """One local process touching many distinct remote hosts/ports in a
    single snapshot is a scan-shaped pattern. Returns process names."""
    by_process: dict[str, set[str]] = {}
    for c in conns:
        by_process.setdefault(c.process, set()).add(c.remote)
    return [p for p, targets in by_process.items() if len(targets) >= threshold]
