"""SQLite event/alert/audit store shared by the agent and the console.

One database, three kinds of truth:
- events:  raw timestamped observations from every engine
- alerts:  owner-facing findings, each with plain-English explanation +
           evidence lines (the copilot contract: no evidence, no verdict)
- audit:   append-only record of actions taken (quarantine, restore,
           delete, rule changes) — feeds the compliance snapshots
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    hostname TEXT, os TEXT, os_version TEXT,
    mac TEXT, ips TEXT, agent_version TEXT,
    token TEXT, enrolled_at REAL, last_seen REAL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL, device_id TEXT, engine TEXT, kind TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL, device_id TEXT, severity TEXT, engine TEXT,
    title TEXT, explanation TEXT, evidence TEXT, status TEXT DEFAULT 'open'
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL, actor TEXT, action TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS dns_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL, device_id TEXT, domain TEXT, verdict TEXT, source TEXT
);
"""


class Store:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    # -- devices ---------------------------------------------------------
    def upsert_device(self, dev: dict) -> None:
        self.conn.execute(
            """INSERT INTO devices (device_id, hostname, os, os_version, mac,
                   ips, agent_version, token, enrolled_at, last_seen)
               VALUES (:device_id, :hostname, :os, :os_version, :mac, :ips,
                   :agent_version, :token, :enrolled_at, :last_seen)
               ON CONFLICT(device_id) DO UPDATE SET
                   hostname=excluded.hostname, ips=excluded.ips,
                   last_seen=excluded.last_seen""",
            dev,
        )
        self.conn.commit()

    def devices(self) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM devices").fetchall()
        return [dict(r) for r in rows]

    # -- events / alerts / audit ----------------------------------------
    def event(self, device_id: str, engine: str, kind: str, detail: dict) -> None:
        self.conn.execute(
            "INSERT INTO events (ts, device_id, engine, kind, detail) VALUES (?,?,?,?,?)",
            (time.time(), device_id, engine, kind, json.dumps(detail)),
        )
        self.conn.commit()

    def alert(self, device_id: str, severity: str, engine: str, title: str,
              explanation: str, evidence: list[str]) -> int:
        cur = self.conn.execute(
            """INSERT INTO alerts (ts, device_id, severity, engine, title,
                   explanation, evidence) VALUES (?,?,?,?,?,?,?)""",
            (time.time(), device_id, severity, engine, title, explanation,
             json.dumps(evidence)),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def events(self, limit: int = 500) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM events ORDER BY ts DESC LIMIT ?", (limit,)
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["detail"] = json.loads(d["detail"] or "{}")
            except (TypeError, json.JSONDecodeError):
                d["detail"] = {}
            out.append(d)
        return out

    def alerts(self, limit: int = 200) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM alerts ORDER BY ts DESC LIMIT ?", (limit,)
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["evidence"] = json.loads(d["evidence"] or "[]")
            out.append(d)
        return out

    def audit(self, actor: str, action: str, detail: dict) -> None:
        self.conn.execute(
            "INSERT INTO audit (ts, actor, action, detail) VALUES (?,?,?,?)",
            (time.time(), actor, action, json.dumps(detail)),
        )
        self.conn.commit()

    def audit_log(self, limit: int = 200) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM audit ORDER BY ts DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def dns_log(self, device_id: str, domain: str, verdict: str, source: str) -> None:
        self.conn.execute(
            "INSERT INTO dns_log (ts, device_id, domain, verdict, source) VALUES (?,?,?,?,?)",
            (time.time(), device_id, domain, verdict, source),
        )
        self.conn.commit()

    def dns_entries(self, limit: int = 200) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM dns_log ORDER BY ts DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]
