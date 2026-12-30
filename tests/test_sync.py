"""Tests for Wave 5: the sync client's off-by-default contract (no
network call while off — verified with a recording opener), the
authenticated send when the owner enables it, settings hygiene
(the token never lands in the settings file), and payload shape."""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall import sync  # noqa: E402
from sentinelwall.config import Config  # noqa: E402
from sentinelwall.store import Store  # noqa: E402


class FakeResponse:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class SyncCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.config = Config(self.tmp)
        self.store = Store(self.config.db_path)
        # A device record with a token, as enrollment would write.
        self.config.device_path.write_text(json.dumps({
            "device_id": "dev-123", "hostname": "testmac",
            "os": "Darwin", "os_version": "macOS", "mac": "a4:83:e7:1b:22:2f",
            "ips": json.dumps(["192.168.1.5"]), "agent_version": "0.2.0",
            "token": "DEVICE-TOKEN-SECRET", "enrolled_at": 1.0,
            "last_seen": 2.0}))
        self.calls = []

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def opener(self, req, timeout=20):
        self.calls.append(req)
        return FakeResponse()


class TestOffByDefault(SyncCase):
    def test_default_settings_are_off(self):
        settings = sync.SyncSettings(self.config).load()
        self.assertFalse(settings["enabled"])
        self.assertEqual(settings["endpoint"], "")

    def test_sync_now_makes_no_network_call_when_off(self):
        result = sync.sync_now(self.config, self.store,
                               opener=self.opener)
        self.assertFalse(result["sent"])
        self.assertIn("off by default", result["reason"])
        self.assertEqual(self.calls, [])  # the contract: zero calls

    def test_enabled_without_endpoint_is_an_error_not_a_send(self):
        sync.SyncSettings(self.config).save(False, "")
        settings = sync.SyncSettings(self.config)
        settings.save(True, "https://console.example/ingest")
        # Endpoint present but simulate it being cleared on disk:
        settings.path.write_text(json.dumps(
            {"enabled": True, "endpoint": ""}))
        result = sync.sync_now(self.config, self.store,
                               opener=self.opener)
        self.assertFalse(result["sent"])
        self.assertEqual(self.calls, [])


class TestEnabledSync(SyncCase):
    def test_send_uses_device_token_and_payload(self):
        sync.SyncSettings(self.config).save(
            True, "https://console.example/.netlify/functions/ingest")
        result = sync.sync_now(self.config, self.store,
                               opener=self.opener, )
        self.assertTrue(result["sent"])
        self.assertEqual(len(self.calls), 1)
        req = self.calls[0]
        self.assertEqual(req.full_url,
                         "https://console.example/.netlify/functions/ingest")
        self.assertEqual(req.get_header("Authorization"),
                         "Bearer DEVICE-TOKEN-SECRET")
        payload = json.loads(req.data.decode())
        self.assertEqual(payload["device"]["device_id"], "dev-123")
        self.assertIn("risk_score", payload)
        self.assertIn("alerts", payload)
        # The token must NOT be inside the payload body.
        self.assertNotIn("DEVICE-TOKEN-SECRET", req.data.decode())

    def test_settings_file_never_contains_token(self):
        sync.SyncSettings(self.config).save(
            True, "https://console.example/ingest")
        raw = sync.SyncSettings(self.config).path.read_text()
        self.assertNotIn("DEVICE-TOKEN-SECRET", raw)
        self.assertNotIn("token", raw.lower())

    def test_enable_requires_url(self):
        with self.assertRaises(ValueError):
            sync.SyncSettings(self.config).save(True, "not a url")


if __name__ == "__main__":
    unittest.main()
