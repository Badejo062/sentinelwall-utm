"""Tests for Stage 2 (activation): ClamAV version/signature state
with fake binaries, feed-key storage (0600, never echoed), Auth-Key
wiring into the abuse.ch loaders with a fake opener, and the
enforcement panel's real-state detection with faked probes."""

import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall import enforcement  # noqa: E402
from sentinelwall.av import ClamAv  # noqa: E402
from sentinelwall.config import Config  # noqa: E402
from sentinelwall.feedkeys import FeedKeys  # noqa: E402
from sentinelwall.feeds import FeedManager  # noqa: E402
from sentinelwall.pf import PfDriver  # noqa: E402
from sentinelwall.policy import PolicySet  # noqa: E402


class FakeBin(unittest.TestCase):
    """Installs fake clamscan/freshclam scripts on PATH."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        clamscan = bin_dir / "clamscan"
        clamscan.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"--version\" ]; then\n"
            "  echo 'ClamAV 1.4.2/27654/Fri Jun 13 08:00:00 2025'\n"
            "  exit 0\n"
            "fi\n"
            "echo \"$1: OK\"\n"
            "exit 0\n")
        clamscan.chmod(0o755)
        freshclam = bin_dir / "freshclam"
        freshclam.write_text("#!/bin/sh\necho 'daily.cvd updated'\nexit 0\n")
        freshclam.chmod(0o755)
        self.old_path = os.environ["PATH"]
        os.environ["PATH"] = str(bin_dir) + os.pathsep + self.old_path

    def tearDown(self):
        os.environ["PATH"] = self.old_path
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestClamAv(FakeBin):
    def test_version_parsed(self):
        version = ClamAv().version()
        self.assertEqual(version["engine"], "1.4.2")
        self.assertEqual(version["database"], "27654")

    def test_signature_status_from_real_files(self):
        sig_dir = self.tmp / "clamav"
        sig_dir.mkdir()
        old = sig_dir / "main.cvd"
        old.write_bytes(b"fake")
        recent = sig_dir / "daily.cvd"
        recent.write_bytes(b"fake")
        now = time.time()
        os.utime(old, (now - 40 * 86400, now - 40 * 86400))
        os.utime(recent, (now - 3600, now - 3600))
        status = ClamAv().signature_status(dirs=[sig_dir])
        self.assertEqual(status["state"], "present")
        self.assertEqual(len(status["files"]), 2)
        self.assertLess(status["freshest_age_days"], 1)

    def test_signature_status_no_database(self):
        empty = self.tmp / "empty"
        empty.mkdir()
        status = ClamAv().signature_status(dirs=[empty])
        self.assertEqual(status["state"], "no signature database found")

    def test_update_signatures_runs_freshclam(self):
        result = ClamAv().update_signatures()
        self.assertTrue(result["ok"])
        self.assertIn("updated", result["reason"])


class KeyCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.config = Config(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestFeedKeys(KeyCase):
    def test_save_get_status_clear(self):
        keys = FeedKeys(self.config)
        self.assertIsNone(keys.get("abusech"))
        self.assertEqual(keys.status(), {"abusech": False})
        keys.save("abusech", "SECRET-KEY-123")
        self.assertEqual(keys.get("abusech"), "SECRET-KEY-123")
        self.assertEqual(keys.status(), {"abusech": True})
        # The status view must never carry the value.
        self.assertNotIn("SECRET-KEY-123", json.dumps(keys.status()))
        mode = stat.S_IMODE(os.stat(keys.path).st_mode)
        self.assertEqual(mode, 0o600)
        self.assertTrue(keys.clear("abusech"))
        self.assertIsNone(keys.get("abusech"))

    def test_empty_key_rejected(self):
        with self.assertRaises(ValueError):
            FeedKeys(self.config).save("abusech", "   ")


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class TestFeedAuthWiring(KeyCase):
    def _manager(self, payloads, auth_key="KEY-42"):
        self.requests = []

        def opener(req, timeout=30):
            self.requests.append(req)
            return FakeResponse(payloads[req.full_url].encode())
        return FeedManager(self.config.feeds_dir, auth_key=auth_key,
                           opener=opener)

    def test_urlhaus_fetch_sends_auth_key_header(self):
        csv_text = ('# comment\n"1","2026-01-01","http://bad.example/x",'
                    '"online","threat","a","b","c"\n')
        mgr = self._manager(
            {"https://urlhaus.abuse.ch/downloads/csv_recent/": csv_text})
        result = mgr.fetch_feed("urlhaus")
        self.assertTrue(result["ok"])
        self.assertEqual(
            self.requests[0].get_header("Auth-key"), "KEY-42")

    def test_hash_set_fetch_with_key(self):
        hashes = "\n".join(["a" * 64, "b" * 64])
        mgr = self._manager(
            {"https://bazaar.abuse.ch/export/txt/sha256/recent/": hashes})
        result = mgr.fetch_hash_set()
        self.assertTrue(result["ok"])
        self.assertEqual(result["entries"], 2)
        self.assertEqual(len(mgr.load_hash_set()), 2)
        row = [r for r in mgr.feed_status()
               if r["name"] == "malwarebazaar_hashes"][0]
        self.assertEqual(row["state"], "current")

    def test_hash_set_without_key_is_honest(self):
        mgr = self._manager({}, auth_key=None)
        result = mgr.fetch_hash_set()
        self.assertFalse(result["ok"])
        self.assertIn("Auth-Key", result["error"])


class FakeDriver(PfDriver):
    def __init__(self, rules):
        self._rules = rules

    def available(self):
        return True

    def current_rules(self):
        return self._rules


class TestEnforcement(KeyCase):
    def test_firewall_applied(self):
        state = enforcement.firewall_state(
            FakeDriver("block drop in quick from <x> to any\n"))
        self.assertEqual(state["state"], "applied")
        self.assertEqual(state["rule_count"], 1)

    def test_firewall_not_applied(self):
        state = enforcement.firewall_state(FakeDriver(""))
        self.assertEqual(state["state"], "not applied")

    def test_firewall_unknown_without_pfctl(self):
        state = enforcement.firewall_state(FakeDriver(None))
        self.assertEqual(state["state"], "unknown")

    def test_dns_pointed(self):
        state = enforcement.dns_state(
            probe=lambda: (["127.0.0.1", "1.1.1.1"], "test"))
        self.assertEqual(state["state"], "pointed at sinkhole")

    def test_dns_not_pointed(self):
        state = enforcement.dns_state(
            probe=lambda: (["8.8.8.8"], "test"))
        self.assertEqual(state["state"], "not pointed at sinkhole")
        self.assertIn("8.8.8.8", state["detail"])

    def test_dns_unknown(self):
        state = enforcement.dns_state(probe=lambda: ([], "test"))
        self.assertEqual(state["state"], "unknown")

    def test_checklist_shape(self):
        from sentinelwall.policy import parse_natural_rule
        policies = PolicySet.load(self.config.policies_path, "dev-1")
        policies.rules.append(parse_natural_rule("block ip 203.0.113.9"))
        panel = enforcement.build_checklist(
            self.config, policies, driver=FakeDriver(""),
            probe=lambda: (["8.8.8.8"], "test"))
        ids = [s["id"] for s in panel["steps"]]
        self.assertEqual(ids, ["rules-generated", "rules-applied",
                               "dns-pointed", "sinkhole-port"])
        self.assertIn("table <sentinelwall_block>",
                      panel["expected_rules"])
        self.assertIn("203.0.113.9", panel["expected_rules"])
        not_applied = panel["steps"][1]
        self.assertFalse(not_applied["done"])
        self.assertIn("sudo pfctl", not_applied["admin_step"])


SETTINGS_SCRIPT = r"""
import os, sys
sys.path.insert(0, os.environ["SW_ROOT"])
from sentinelwall.config import Config
from sentinelwall.feedkeys import FeedKeys
config = Config()
FeedKeys(config).save("abusech", "TOPSECRET-KEY-99")
import console.app as console
console.CTX.complete_signin("Test Person", "test@example.com")
settings = console.page_settings().decode()
assert "TOPSECRET-KEY-99" not in settings, "key leaked into Settings HTML"
assert "saved (value never shown)" in settings
av = console.page_antivirus().decode()
assert "not installed" in av, "honest ClamAV absence state missing"
enf = console.page_enforcement().decode()
assert "Enforcement" in enf and "Generated firewall rules" in enf
print("console-stage2 OK")
"""


class TestConsoleStage2(unittest.TestCase):
    def test_settings_never_echoes_key(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            env = dict(os.environ)
            env["SENTINELWALL_HOME"] = str(tmp)
            env["SW_ROOT"] = str(Path(__file__).resolve().parent.parent)
            # No fake clamscan on this PATH: absence state is asserted.
            env["PATH"] = "/usr/bin:/bin"
            proc = subprocess.run([sys.executable, "-c", SETTINGS_SCRIPT],
                                  capture_output=True, text=True,
                                  timeout=60, env=env)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertIn("console-stage2 OK", proc.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
