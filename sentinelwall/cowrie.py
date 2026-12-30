"""Cowrie honeypot integration — the honest local way (Wave 3).

Cowrie is a separate open-source SSH/Telnet honeypot. SentinelWall
does not install it, run it, or invent its data. The integration is
a log importer:

- The owner runs Cowrie (repo bundle: cowrie/cowrie.cfg.snippet)
  and sets the path to Cowrie's JSON log in the console.
- This module reads NEW lines from that log and turns real events
  into SentinelWall alerts (failed logins, a successful login,
  commands typed in the fake shell) and store events (connections).
- The importer tracks its byte offset in a state file, so each line
  is imported once; a rotated (shrunk) file restarts from zero.
- No path configured, or the file is not there: the status is
  "not connected". There are no sample sessions anywhere.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path

CONFIG_FILENAME = "cowrie.json"
STATE_FILENAME = "cowrie-import.json"

ALERT_EVENTS = {
    "cowrie.login.failed": ("medium", "Honeypot login attempt failed"),
    "cowrie.login.success": ("high", "Honeypot login SUCCEEDED"),
    "cowrie.command.input": ("medium", "Command typed in the honeypot"),
}
EVENT_EVENTS = {"cowrie.session.connect", "cowrie.session.closed",
                "cowrie.client.version", "cowrie.client.kex"}


class CowrieConfig:
    def __init__(self, config):
        self.path = Path(config.data_dir) / CONFIG_FILENAME
        self.state_path = Path(config.data_dir) / STATE_FILENAME

    def log_path(self) -> str | None:
        if self.path.exists():
            try:
                value = json.loads(self.path.read_text()).get("log_path")
                return value or None
            except (OSError, json.JSONDecodeError):
                return None
        return None

    def set_log_path(self, log_path: str) -> None:
        log_path = (log_path or "").strip()
        if not log_path:
            raise ValueError("Enter the path to Cowrie's cowrie.json "
                             "log file.")
        self.path.write_text(json.dumps({"log_path": log_path}, indent=2))

    def status(self) -> dict:
        path = self.log_path()
        if not path:
            return {"state": "not connected",
                    "detail": "No Cowrie log path is configured. Run "
                              "Cowrie with the repo bundle "
                              "(cowrie/cowrie.cfg.snippet), then set "
                              "the path to its cowrie.json log here."}
        target = Path(path).expanduser()
        if not target.exists():
            return {"state": "not connected",
                    "detail": f"Configured log path {path} does not "
                              "exist yet — Cowrie has not written a "
                              "log there (or Cowrie is not running)."}
        stat = target.stat()
        return {"state": "connected", "log_path": str(target),
                "detail": f"Log file present ({stat.st_size} bytes, "
                          f"last written "
                          f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(stat.st_mtime))})."}


def _parse_ts(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(
            value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def import_new(config, store, device_id: str) -> dict:
    """Import new Cowrie log lines into the store. Returns honest
    counts; a missing file imports nothing and says so."""
    cfg = CowrieConfig(config)
    status = cfg.status()
    if status["state"] != "connected":
        return {"ok": False, "lines": 0, "alerts": 0, "events": 0,
                "reason": status["detail"]}
    target = Path(status["log_path"])
    state = {}
    if cfg.state_path.exists():
        try:
            state = json.loads(cfg.state_path.read_text())
        except (OSError, json.JSONDecodeError):
            state = {}
    offset = int(state.get("offset", 0))
    if target.stat().st_size < offset:
        offset = 0  # log rotated: start over rather than skip history
    counts = {"ok": True, "lines": 0, "alerts": 0, "events": 0,
              "skipped": 0}
    with target.open("rb") as fh:
        fh.seek(offset)
        chunk = fh.read()
    text = chunk.decode("utf-8", errors="replace")
    lines = text.splitlines()
    # Only consume complete lines; a partial last line (Cowrie is
    # mid-write) is left for the next import.
    if text and not text.endswith("\n") and lines:
        lines = lines[:-1]
    consumed = 0
    for line in lines:
        consumed += len(line.encode("utf-8")) + 1
        line = line.strip()
        if not line:
            continue
        counts["lines"] += 1
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            counts["skipped"] += 1
            continue
        _import_record(record, store, device_id, counts)
    cfg.state_path.write_text(json.dumps(
        {"offset": offset + consumed, "updated_at": time.time()}))
    return counts


def _import_record(record: dict, store, device_id: str,
                   counts: dict) -> None:
    eventid = record.get("eventid", "")
    session = record.get("session", "unknown")
    src_ip = record.get("src_ip", "unknown source")
    ts = _parse_ts(record.get("timestamp"))
    when = (time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))
            if ts else "time not recorded")
    if eventid in ALERT_EVENTS:
        severity, title = ALERT_EVENTS[eventid]
        evidence = [f"Session {session} from {src_ip} at {when}."]
        if record.get("username") or record.get("password"):
            evidence.append(
                f"Credentials tried: {record.get('username', '?')} / "
                f"{record.get('password', '?')}")
        if record.get("input"):
            evidence.append(f"Command: {record['input']}")
        explanation = (
            "Someone reached the Cowrie honeypot — the decoy SSH "
            "server — and " +
            {"cowrie.login.failed": "tried to log in and failed.",
             "cowrie.login.success": "LOGGED IN to the decoy. They "
             "are inside a fake shell with no real files and no route "
             "to the real network; everything they type is recorded.",
             "cowrie.command.input": "typed a command in the fake "
             "shell."}[eventid] +
            " A honeypot hit means something is probing this network; "
            "the decoy did its job.")
        store.alert(device_id, severity, "honeypot", title,
                    explanation, evidence)
        counts["alerts"] += 1
    elif eventid in EVENT_EVENTS:
        store.event(device_id, "honeypot", eventid,
                      {"session": session, "src_ip": src_ip,
                       "cowrie_ts": record.get("timestamp")})
        counts["events"] += 1
