"""Windows connection monitor — `netstat -ano` + `tasklist` (Wave 2).

The Windows counterpart of the lsof-based monitor in
sentinelwall/connmon.py. It produces the SAME connmon.Connection
records, so every detection built on them — the RAT-relay watch and
the port-scan shape check in sentinelwall/agent.py — works
unchanged on Windows.

Sources (both ship with Windows, no admin needed for these views):
- `netstat -ano` — protocol, local address, foreign address, state,
  owning PID. It does not report the owning user; the Connection
  `user` field is therefore honestly empty on Windows (netstat -b
  would name executables but needs elevation, and the agent never
  elevates).
- `tasklist /fo csv /nh` — PID → image name, for the process field.
"""

from __future__ import annotations

import csv
import io
import subprocess

from ..connmon import Connection


def _split_addr(addr: str) -> tuple[str, str]:
    """'192.168.1.5:52311' -> ('192.168.1.5', '52311');
    '[::1]:443' -> ('::1', '443'); '*:*' -> ('*', '*')."""
    addr = addr.strip()
    if addr.startswith("["):
        host, _, rest = addr.partition("]")
        return host[1:], rest.lstrip(":")
    host, _, port = addr.rpartition(":")
    return (host or addr), (port or "")


def parse_netstat(text: str) -> list[dict]:
    """Parse `netstat -ano` output into raw rows:
    {proto, local, foreign, state, pid}. Header and blank lines are
    skipped; UDP rows have no state (empty string)."""
    rows: list[dict] = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        proto = parts[0].upper()
        if proto not in ("TCP", "UDP"):
            continue
        if proto == "TCP":
            if len(parts) < 5:
                continue
            local, foreign, state, pid = parts[1], parts[2], parts[3], parts[4]
        else:
            local, foreign, state, pid = parts[1], parts[2], "", parts[3]
        try:
            pid_int = int(pid)
        except ValueError:
            continue
        rows.append({"proto": proto, "local": local, "foreign": foreign,
                     "state": state, "pid": pid_int})
    return rows


def parse_tasklist(text: str) -> dict[int, str]:
    """Parse `tasklist /fo csv /nh` output into {pid: image name}."""
    out: dict[int, str] = {}
    for row in csv.reader(io.StringIO(text or "")):
        if len(row) < 2:
            continue
        try:
            out[int(row[1])] = row[0]
        except ValueError:
            continue
    return out


_NO_REMOTE = {"0.0.0.0", "::", "*", ""}


def build_connections(netstat_text: str,
                      tasklist_text: str = "") -> list[Connection]:
    """Combine netstat + tasklist output into Connection records.

    Rows with no real remote (listeners: foreign 0.0.0.0:0, [::]:0,
    *:*) are excluded — the same shape the lsof parser produces,
    since it only sees connected pairs."""
    names = parse_tasklist(tasklist_text)
    conns: list[Connection] = []
    for row in parse_netstat(netstat_text):
        rip, rport = _split_addr(row["foreign"])
        if rip in _NO_REMOTE:
            continue
        try:
            port = int(rport)
        except ValueError:
            continue
        conns.append(Connection(
            process=names.get(row["pid"], f"pid {row['pid']}"),
            pid=row["pid"], user="",
            local=row["local"], remote_ip=rip, remote_port=port,
            state=row["state"]))
    return conns


def _default_run(argv: list[str]) -> str | None:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout if proc.returncode == 0 else None


def snapshot(run=None) -> list[Connection]:
    """Take a live snapshot. Returns [] when netstat is unavailable.
    `run` is injectable for tests: argv -> stdout text or None."""
    run = run or _default_run
    netstat_text = run(["netstat", "-ano"])
    if netstat_text is None:
        return []
    tasklist_text = run(["tasklist", "/fo", "csv", "/nh"]) or ""
    return build_connections(netstat_text, tasklist_text)
