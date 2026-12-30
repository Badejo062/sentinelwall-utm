"""DEC-09 hardening tests: corruption recovery and input
robustness, each tied to a failure that was actually reachable
before the fix — a corrupt store DB crashed every caller, a torn
feed-status file took the Feeds page down, a zero-entry feed
download silently emptied the blocklist, a corrupt device record
crashed enrollment, and a malformed Content-Length killed console
requests with no response at all."""

import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall import feeds as feeds_mod  # noqa: E402
from sentinelwall.config import Config  # noqa: E402
from sentinelwall.enrollment import enroll  # noqa: E402
from sentinelwall.feeds import FeedManager  # noqa: E402
from sentinelwall.policy import PolicySet  # noqa: E402
from sentinelwall.quarantine import Vault  # noqa: E402
from sentinelwall.store import Store  # noqa: E402


class TempCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.config = Config(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestStoreRecovery(TempCase):
    def test_corrupt_db_moved_aside_and_store_usable(self):
        db = self.tmp / "sentinelwall.db"
        db.write_bytes(b"this is not a sqlite database at all" * 10)
        store = Store(db)
        self.assertIsNotNone(store.recovered_from)
        self.assertTrue(store.recovered_from.exists())
        self.assertIn("corrupt", store.recovered_from.name)
        # The fresh store works, and the recovery itself is in the
        # audit trail — never silent.
        store.alert("dev", "low", "test", "t", "e", [])
        self.assertEqual(len(store.alerts()), 1)
        actions = [r["action"] for r in store.audit_log()]
        self.assertIn("store_recovered_from_corruption", actions)

    def test_alerts_survive_corrupt_evidence_row(self):
        store = Store(self.config.db_path)
        store.conn.execute(
            "INSERT INTO alerts (ts, device_id, severity, engine,"
            " title, explanation, evidence, status) VALUES"
            " (?, 'dev', 'low', 'x', 't', 'e', 'not json{', 'open')",
            (time.time(),))
        store.conn.commit()
        rows = store.alerts()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["evidence"], [])


class TestVaultRecovery(TempCase):
    def test_corrupt_manifest_moved_aside(self):
        vault = Vault(self.config.vault_dir, None)
        vault.manifest_path.write_text("{ torn json")
        target = self.tmp / "f.txt"
        target.write_text("hello")
        item = vault.quarantine(target, "test", "clean",
                                ["round trip"])
        self.assertTrue(
            list(self.config.vault_dir.glob("manifest.json.corrupt-*")))
        vault.restore(item["id"])
        self.assertEqual(target.read_text(), "hello")


class TestFeedHardening(TempCase):
    def test_corrupt_status_reads_as_unfetched(self):
        mgr = FeedManager(self.tmp / "feeds")
        mgr.status_path.write_text("not json at all")
        rows = mgr.feed_status()
        self.assertTrue(all(r["state"] == "not yet fetched"
                            for r in rows))

    def test_zero_entry_fetch_refused_and_copy_untouched(self):
        dest_dir = self.tmp / "feeds"
        mgr = FeedManager(dest_dir)
        good = "0.0.0.0 ads.example.com\n0.0.0.0 tracker.example.net\n"
        (dest_dir / "stevenblack.hosts").write_text(good)

        def error_page_opener(req, timeout=30):
            return io.BytesIO(b"<html><body>503 oops</body></html>")
        mgr2 = FeedManager(dest_dir, opener=error_page_opener)
        with self.assertRaises(ValueError):
            mgr2.fetch_feed("stevenblack")
        self.assertEqual((dest_dir / "stevenblack.hosts")
                         .read_text(), good)
        self.assertFalse(mgr2.status_path.exists())

    def test_oversized_download_refused(self):
        def big_opener(req, timeout=30):
            return io.BytesIO(b"0.0.0.0 x.example\n" * 100)
        mgr = FeedManager(self.tmp / "feeds", opener=big_opener)
        original = feeds_mod.MAX_FEED_BYTES
        feeds_mod.MAX_FEED_BYTES = 64
        try:
            with self.assertRaises(ValueError):
                mgr.fetch_feed("stevenblack")
        finally:
            feeds_mod.MAX_FEED_BYTES = original
        self.assertFalse((self.tmp / "feeds" / "stevenblack.hosts")
                         .exists())


class TestEnrollmentAndPolicyRecovery(TempCase):
    def test_enroll_with_corrupt_device_record(self):
        store = Store(self.config.db_path)
        self.config.device_path.write_text("{ not json")
        record = enroll(self.config, store)
        self.assertTrue(record["device_id"])

    def test_policy_load_with_corrupt_file(self):
        path = self.config.policies_path
        path.write_text("[ broken")
        loaded = PolicySet.load(path, "dev-1")
        self.assertEqual(loaded.rules, [])
        self.assertTrue(
            list(path.parent.glob("policies.json.corrupt-*")))


class TestConsolePostRobustness(unittest.TestCase):
    """Boot the real console in a subprocess and throw malformed
    POSTs at it over a raw socket: each must get an HTTP response,
    and the server must still serve afterwards."""

    PORT = 18787

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        env = dict(os.environ)
        env["SENTINELWALL_HOME"] = str(self.tmp)
        root = Path(__file__).resolve().parent.parent
        self.proc = subprocess.Popen(
            [sys.executable, str(root / "console" / "app.py"),
             "--port", str(self.PORT)],
            env=env, stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT, text=True)
        self.addCleanup(self._stop)
        self._wait_up()
        self._signin()

    def _stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _wait_up(self):
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(
                        f"http://127.0.0.1:{self.PORT}/",
                        timeout=2) as resp:
                    if resp.status == 200:
                        return
            except OSError:
                time.sleep(0.25)
        raise RuntimeError("console did not start")

    def _signin(self):
        body = b"name=Test+Person&email=test%40example.com"
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.PORT}/welcome", data=body,
            headers={"Content-Type":
                     "application/x-www-form-urlencoded"})
        try:
            urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError:
            pass  # a 303 redirect surfaces as success path anyway

    def _raw(self, payload: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", self.PORT),
                                      timeout=5) as sock:
            sock.sendall(payload)
            sock.settimeout(3)
            chunks = []
            try:
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
            except socket.timeout:
                pass
            return b"".join(chunks)

    def test_garbage_content_length_gets_400(self):
        resp = self._raw(b"POST /policies/add HTTP/1.1\r\n"
                         b"Host: 127.0.0.1\r\n"
                         b"Content-Length: abc\r\n\r\n")
        self.assertIn(b"400", resp.split(b"\r\n", 1)[0])

    def test_oversized_body_gets_413(self):
        resp = self._raw(b"POST /policies/add HTTP/1.1\r\n"
                         b"Host: 127.0.0.1\r\n"
                         b"Content-Length: 3000000\r\n\r\n")
        self.assertIn(b"413", resp.split(b"\r\n", 1)[0])

    def test_server_still_serves_afterwards(self):
        self._raw(b"POST /policies/add HTTP/1.1\r\n"
                  b"Host: 127.0.0.1\r\n"
                  b"Content-Length: abc\r\n\r\n")
        with urllib.request.urlopen(
                f"http://127.0.0.1:{self.PORT}/diagnostics",
                timeout=5) as resp:
            body = resp.read().decode()
        self.assertEqual(resp.status, 200)
        self.assertIn("verify protection", body.lower())


if __name__ == "__main__":
    unittest.main()
