"""DEC-09 tests: the Diagnostics ("Verify protection") checks run
end to end against a real store, sinkhole, vault and pipeline in a
temp home. The EICAR check must leave no EICAR bytes anywhere, and
the VPN honesty check must catch an overclaiming status."""

import hashlib
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall import diagnostics as diag  # noqa: E402
from sentinelwall.config import Config  # noqa: E402
from sentinelwall.quarantine import Vault  # noqa: E402
from sentinelwall.store import Store  # noqa: E402
from sentinelwall.vpn import VpnManager  # noqa: E402


class FakeAv:
    """An AV engine that is present and healthy (the sandbox has
    no ClamAV; the pipeline's hash layer is what catches EICAR
    here, exactly as designed)."""

    def available(self):
        return True

    def version(self):
        return {"engine": "1.4.2", "database": "27000",
                "database_date": "Dec 29 2026"}

    def signature_status(self):
        return {"state": "present", "freshest_age_days": 0.5}

    def status(self):
        return "fake engine present"

    def scan(self, path):
        return {"verdict": "clean", "signature": None}


class FakeWatch:
    LABEL = "Full Disk Access (TCC)"
    UNAVAILABLE_REASON = "not applicable in the test"

    def current_grants(self):
        return {"Camera": ["com.example.app"]}

    def status(self):
        return "fake watch readable"


class FreshFeeds:
    def feed_status(self):
        return [{"name": "stevenblack", "label": "SB",
                 "state": "current", "last_fetched": time.time(),
                 "entries": 86051}]

    def load_hash_set(self):
        return set()


class OverclaimVpn:
    def status(self):
        return {"state": "connected", "detail": "trust me",
                "interfaces": [{"name": "wg0", "peers": [
                    {"handshake_age_seconds": 99999}]}]}


class HonestConnectedVpn:
    def status(self):
        return {"state": "connected",
                "detail": "fresh handshake",
                "interfaces": [{"name": "wg0", "peers": [
                    {"handshake_age_seconds": 12}]}]}


class DiagCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.config = Config(self.tmp)
        self.store = Store(self.config.db_path)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def diagnostics(self, **overrides):
        kwargs = {"feeds": FreshFeeds(), "av": FakeAv(),
                  "watch": FakeWatch(),
                  "vpn": VpnManager(self.config, self.store)}
        kwargs.update(overrides)
        return diag.Diagnostics(self.config, self.store, **kwargs)

    def states(self, record):
        return {r["id"]: r["state"] for r in record["results"]}


class TestEicarConstant(unittest.TestCase):
    def test_eicar_string_is_the_published_one(self):
        raw = diag.EICAR_TEXT.encode("ascii")
        self.assertEqual(len(raw), 68)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         diag.EICAR_SHA256)


class TestIndividualChecks(DiagCase):
    def test_dns_round_trip_passes(self):
        result = self.diagnostics().check_dns()
        self.assertEqual(result["state"], "pass", result["detail"])

    def test_eicar_caught_and_cleaned(self):
        result = self.diagnostics().check_scanner_eicar()
        self.assertEqual(result["state"], "pass", result["detail"])
        # No EICAR bytes survive anywhere under the data home.
        needle = diag.EICAR_TEXT.encode("ascii")
        for path in self.tmp.rglob("*"):
            if path.is_file():
                self.assertNotIn(needle, path.read_bytes(),
                                 f"EICAR left in {path}")
        # The vault manifest records the catch, marked deleted.
        vault = Vault(self.config.vault_dir, self.store)
        eicar_items = [i for i in vault.items()
                       if "eicar" in i["original_name"]]
        self.assertEqual(len(eicar_items), 1)
        self.assertEqual(eicar_items[0]["status"], "deleted")
        # And the owner's REAL alert list has no self-test alert:
        # the pipeline ran against a throwaway store.
        self.assertEqual(self.store.alerts(), [])

    def test_quarantine_round_trip_passes(self):
        result = self.diagnostics().check_quarantine_roundtrip()
        self.assertEqual(result["state"], "pass", result["detail"])

    def test_feeds_fresh_and_stale(self):
        self.assertEqual(self.diagnostics().check_feeds()["state"],
                         "pass")

        class NeverFetched:
            def feed_status(self):
                return [{"name": "stevenblack", "label": "SB",
                         "state": "not yet fetched",
                         "last_fetched": None, "entries": 0}]

            def load_hash_set(self):
                return set()
        result = self.diagnostics(feeds=NeverFetched()).check_feeds()
        self.assertEqual(result["state"], "fail")
        self.assertIn("never been fetched", result["detail"])

    def test_av_and_watch_checks(self):
        d = self.diagnostics()
        self.assertEqual(d.check_av()["state"], "pass")
        self.assertEqual(d.check_permission_watch()["state"], "pass")

    def test_vpn_honesty_catches_overclaim(self):
        d = self.diagnostics(vpn=OverclaimVpn())
        self.assertEqual(d.check_vpn_honesty()["state"], "fail")
        d2 = self.diagnostics(vpn=HonestConnectedVpn())
        self.assertEqual(d2.check_vpn_honesty()["state"], "pass")


class TestFullRun(DiagCase):
    def test_run_all_persists_and_audits(self):
        record = self.diagnostics().run_all()
        states = self.states(record)
        # Real checks that can pass in the sandbox do pass.
        self.assertEqual(states["dns"], "pass")
        self.assertEqual(states["scanner"], "pass")
        self.assertEqual(states["quarantine"], "pass")
        self.assertEqual(states["feeds"], "pass")
        self.assertEqual(states["antivirus"], "pass")
        self.assertEqual(states["permission-watch"], "pass")
        # Platform-dependent checks are honest, never faked green:
        # no pfctl on this machine, no WireGuard tools installed.
        self.assertIn(states["firewall"],
                      ("pass", "fail", "not-available"))
        self.assertEqual(states["vpn"], "not-available")
        # Summary counts agree with the rows.
        counts = record["summary"]
        self.assertEqual(sum(counts.values()),
                         len(record["results"]))
        self.assertEqual(
            counts["pass"],
            sum(1 for s in states.values() if s == "pass"))
        self.assertIn("checks passed", record["plain_summary"])
        # The record persists and reloads; the run is audited.
        loaded = diag.last_run(self.config)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["ran_at"], record["ran_at"])
        actions = [r["action"] for r in self.store.audit_log()]
        self.assertIn("diagnostics_run", actions)

    def test_broken_check_reports_fail_not_crash(self):
        class ExplodingWatch(FakeWatch):
            def current_grants(self):
                raise RuntimeError("boom")
        record = self.diagnostics(watch=ExplodingWatch()).run_all()
        states = self.states(record)
        self.assertEqual(states["permission-watch"], "fail")
        row = next(r for r in record["results"]
                   if r["id"] == "permission-watch")
        self.assertIn("errored", row["detail"])

    def test_last_run_none_before_any_run(self):
        self.assertIsNone(diag.last_run(self.config))


if __name__ == "__main__":
    unittest.main()
