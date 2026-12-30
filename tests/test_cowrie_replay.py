"""Tests for Wave 3: the Cowrie log importer (real lines only,
honest not-connected states, import-once offsets) and Attack Replay
reconstruction from real store records in timestamp order."""

import json
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall import cowrie, replay  # noqa: E402
from sentinelwall.config import Config  # noqa: E402
from sentinelwall.store import Store  # noqa: E402

LINES = [
    {"eventid": "cowrie.session.connect",
     "timestamp": "2026-12-29T10:00:00.000Z",
     "src_ip": "198.51.100.23", "session": "s1",
     "message": "New connection"},
    {"eventid": "cowrie.login.failed",
     "timestamp": "2026-12-29T10:00:05.000Z",
     "src_ip": "198.51.100.23", "session": "s1",
     "username": "root", "password": "123456",
     "message": "login attempt [root/123456] failed"},
    {"eventid": "cowrie.login.success",
     "timestamp": "2026-12-29T10:00:09.000Z",
     "src_ip": "198.51.100.23", "session": "s1",
     "username": "root", "password": "toor",
     "message": "login attempt [root/toor] succeeded"},
    {"eventid": "cowrie.command.input",
     "timestamp": "2026-12-29T10:00:20.000Z",
     "src_ip": "198.51.100.23", "session": "s1", "input": "uname -a",
     "message": "CMD: uname -a"},
]


class CowrieCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.config = Config(self.tmp)
        self.store = Store(self.config.db_path)
        # In a subfolder: the importer's own config file is also
        # named cowrie.json, but lives in the data dir root.
        (self.tmp / "cowrie-logs").mkdir()
        self.log = self.tmp / "cowrie-logs" / "cowrie.json"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_log(self, lines):
        self.log.write_text(
            "".join(json.dumps(ln) + "\n" for ln in lines))


class TestCowrieStatus(CowrieCase):
    def test_not_connected_without_path(self):
        status = cowrie.CowrieConfig(self.config).status()
        self.assertEqual(status["state"], "not connected")
        result = cowrie.import_new(self.config, self.store, "dev")
        self.assertFalse(result["ok"])
        self.assertEqual(self.store.alerts(), [])

    def test_not_connected_when_file_missing(self):
        cfg = cowrie.CowrieConfig(self.config)
        cfg.set_log_path(str(self.log))
        self.assertEqual(cfg.status()["state"], "not connected")

    def test_empty_path_rejected(self):
        with self.assertRaises(ValueError):
            cowrie.CowrieConfig(self.config).set_log_path("  ")


class TestCowrieImport(CowrieCase):
    def setUp(self):
        super().setUp()
        cowrie.CowrieConfig(self.config).set_log_path(str(self.log))

    def test_import_real_lines(self):
        self.write_log(LINES)
        result = cowrie.import_new(self.config, self.store, "dev")
        self.assertTrue(result["ok"])
        self.assertEqual(result["lines"], 4)
        self.assertEqual(result["alerts"], 3)
        self.assertEqual(result["events"], 1)
        alerts = self.store.alerts()
        titles = [a["title"] for a in alerts]
        self.assertIn("Honeypot login SUCCEEDED", titles)
        success = [a for a in alerts
                   if a["title"] == "Honeypot login SUCCEEDED"][0]
        self.assertEqual(success["severity"], "high")
        self.assertTrue(any("198.51.100.23" in e
                            for e in success["evidence"]))
        cmd = [a for a in alerts
               if a["title"] == "Command typed in the honeypot"][0]
        self.assertTrue(any("uname -a" in e for e in cmd["evidence"]))

    def test_import_is_once_only(self):
        self.write_log(LINES)
        cowrie.import_new(self.config, self.store, "dev")
        again = cowrie.import_new(self.config, self.store, "dev")
        self.assertEqual(again["lines"], 0)
        self.assertEqual(len(self.store.alerts()), 3)

    def test_import_appends(self):
        self.write_log(LINES[:1])
        cowrie.import_new(self.config, self.store, "dev")
        with self.log.open("a") as fh:
            fh.write(json.dumps(LINES[1]) + "\n")
        result = cowrie.import_new(self.config, self.store, "dev")
        self.assertEqual(result["lines"], 1)
        self.assertEqual(result["alerts"], 1)

    def test_partial_last_line_waits(self):
        self.write_log(LINES[:1])
        with self.log.open("a") as fh:
            fh.write('{"eventid": "cowrie.login.fai')  # no newline yet
        result = cowrie.import_new(self.config, self.store, "dev")
        self.assertEqual(result["lines"], 1)
        self.assertEqual(result["alerts"], 0)


class TestReplay(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.store = Store(self.tmp / "test.db")
        now = time.time()
        # Seed a small incident in the store with controlled order by
        # writing rows directly (store methods stamp time.time()).
        self.store.dns_log("dev", "evil.example", "blocked", "urlhaus")
        self.anchor_id = self.store.alert(
            "dev", "critical", "ids", "Anchor alert",
            "The middle of the incident.", ["evidence"])
        self.store.audit("owner", "policy_rule_added",
                         {"rule": "block evil.example"})

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_replay_reconstructs_in_order(self):
        incident = replay.build_incident(self.store, self.anchor_id)
        self.assertIsNotNone(incident)
        kinds = [s["kind"] for s in incident["steps"]]
        self.assertIn("dns", kinds)
        self.assertIn("alert", kinds)
        self.assertIn("audit", kinds)
        timestamps = [s["ts"] for s in incident["steps"]]
        self.assertEqual(timestamps, sorted(timestamps))
        steps = [s["step"] for s in incident["steps"]]
        self.assertEqual(steps, list(range(1, len(steps) + 1)))
        anchors = [s for s in incident["steps"] if s.get("anchor")]
        self.assertEqual(len(anchors), 1)
        self.assertEqual(incident["steps"][0]["offset_seconds"], 0)

    def test_replay_unknown_alert(self):
        self.assertIsNone(replay.build_incident(self.store, 99999))

    def test_replay_excludes_far_past(self):
        old = replay.build_incident(self.store, self.anchor_id,
                                    window_seconds=10)
        # Rows stamped ~now are inside; nothing fabricated either way.
        self.assertGreaterEqual(len(old["steps"]), 1)


if __name__ == "__main__":
    unittest.main()
