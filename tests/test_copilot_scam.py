"""Tests for Wave 4: copilot explanations (propose-only) and the
message analyzer, typosquat lookalike detection, RDAP age signals
with a fake fetcher + cache, and compliance snapshots scored from
real state with masked exports (DEC-07)."""

import json
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall import compliance, copilot  # noqa: E402
from sentinelwall.config import Config  # noqa: E402
from sentinelwall.scamwatch import (  # noqa: E402
    ScamWatch, levenshtein, lookalike_reasons)


class TestCopilotExplain(unittest.TestCase):
    def test_known_engine(self):
        out = copilot.explain_alert({"engine": "rat-guard"})
        self.assertIn("remote-access", out["meaning"])
        self.assertTrue(out["actions"])
        self.assertIn("never takes action", out["note"])

    def test_unknown_engine_fallback(self):
        out = copilot.explain_alert({"engine": "mystery"})
        self.assertIn("evidence", out["meaning"])


SCAMMY = """From: PayPal Security <alerts@paypa1-secure.example>
Reply-To: help@totally-different.example
Subject: URGENT: account suspended

Dear customer,
Your account will be closed within 24 hours. Verify your account
immediately and send a gift card to unlock it.
<a href="https://evil-login.example/steal">paypal.com</a>
"""

BENIGN = """From: Library <notices@citylibrary.org>
Subject: Your book is ready

Hi, the book you reserved is ready for pickup at the front desk.
"""


class TestAnalyzeMessage(unittest.TestCase):
    def test_scammy_message_flags(self):
        result = copilot.analyze_message(SCAMMY,
                                         watched_domains=["paypal.com"])
        checks = [f["check"] for f in result["findings"]]
        self.assertIn("Reply-To mismatch", checks)
        self.assertIn("Link text does not match destination", checks)
        self.assertIn("Urgency / money language", checks)
        self.assertIn("Sender domain looks like a watched brand",
                      checks)
        self.assertTrue(result["verdict"].startswith("High risk"))
        self.assertIn("only the text you pasted", result["honesty"])

    def test_benign_message_no_flags_but_honest(self):
        result = copilot.analyze_message(BENIGN)
        self.assertEqual(result["findings"], [])
        self.assertIn("not a safety guarantee", result["verdict"])

    def test_empty_message(self):
        result = copilot.analyze_message("")
        self.assertEqual(result["score"], 0)


class TestLookalikes(unittest.TestCase):
    def test_exact_and_subdomain_are_legit(self):
        self.assertEqual(lookalike_reasons("paypal.com", "paypal.com"),
                         [])
        self.assertEqual(
            lookalike_reasons("login.paypal.com", "paypal.com"), [])

    def test_homoglyph(self):
        reasons = lookalike_reasons("paypa1.com", "paypal.com")
        self.assertTrue(any("homoglyph" in r for r in reasons))

    def test_edit_distance(self):
        reasons = lookalike_reasons("paypl.com", "paypal.com")
        self.assertTrue(any("edit distance" in r for r in reasons))

    def test_brand_as_subdomain_of_other(self):
        reasons = lookalike_reasons("paypal.com.evil.example",
                                    "paypal.com")
        self.assertTrue(any("subdomain" in r for r in reasons))

    def test_different_tld(self):
        reasons = lookalike_reasons("paypal.xyz", "paypal.com")
        self.assertTrue(any("different TLD" in r for r in reasons))

    def test_unrelated_domain(self):
        self.assertEqual(lookalike_reasons("example.org", "paypal.com"),
                         [])

    def test_levenshtein(self):
        self.assertEqual(levenshtein("kitten", "sitting"), 3)
        self.assertEqual(levenshtein("same", "same"), 0)


class ScamCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.config = Config(self.tmp)
        self.watch = ScamWatch(self.config)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestWatchList(ScamCase):
    def test_add_remove(self):
        self.watch.add("PayPal.com")
        self.assertEqual(self.watch.watched(), ["paypal.com"])
        self.watch.add("paypal.com")  # no duplicate
        self.assertEqual(len(self.watch.watched()), 1)
        self.watch.remove("paypal.com")
        self.assertEqual(self.watch.watched(), [])

    def test_scan_domains(self):
        self.watch.add("paypal.com")
        findings = self.watch.scan_domains(
            ["paypa1.com", "example.org", "paypal.com"])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["domain"], "paypa1.com")


class TestRdap(ScamCase):
    def test_new_domain_signal_and_cache(self):
        young = time.time() - 5 * 86400
        calls = []

        def fetcher(domain):
            calls.append(domain)
            return young
        signal = self.watch.rdap_signal("scammy-new.example",
                                        fetcher=fetcher)
        self.assertIn("NEWLY REGISTERED", signal["signal"])
        self.assertEqual(signal["age_days"], 5.0)
        again = self.watch.rdap_signal(
            "scammy-new.example",
            fetcher=lambda d: 0)  # would change the answer if called
        self.assertTrue(again["cached"])
        self.assertEqual(len(calls), 1)

    def test_old_domain_and_unknown(self):
        old = time.time() - 900 * 86400
        signal = self.watch.rdap_signal("old.example",
                                        fetcher=lambda d: old)
        self.assertIn("established", signal["signal"])
        unknown = self.watch.rdap_signal("nodata.example",
                                         fetcher=lambda d: None)
        self.assertIsNone(unknown["age_days"])
        self.assertIn("unknown", unknown["signal"])


def _state(**overrides):
    base = {"clamav": True, "clamav_sig_state": "present",
            "feeds_current": 3, "feeds_total": 3,
            "tcc_available": True, "firewall_state": "applied",
            "dns_state": "pointed at sinkhole",
            "vpn_state": "disconnected", "audit_entries": 12,
            "device_enrolled": True, "owner_signed_in": True,
            "quarantine_items": 1, "alerts_total": 4, "risk_score": 85}
    base.update(overrides)
    return base


class TestCompliance(unittest.TestCase):
    def test_statuses_from_real_state(self):
        snap = compliance.build_snapshot(_state())
        by_id = {(c["framework"], c["id"]): c
                 for c in snap["controls"]}
        self.assertEqual(by_id[("HIPAA", "164.312(b)")]["status"],
                         "met")
        # VPN configured but down is NOT transmission security.
        self.assertEqual(by_id[("HIPAA", "164.312(e)(1)")]["status"],
                         "unmet")
        self.assertEqual(snap["summary"]["met"] +
                         snap["summary"]["unmet"] +
                         snap["summary"]["unknown"],
                         len(snap["controls"]))

    def test_unmet_shows_unmet(self):
        snap = compliance.build_snapshot(
            _state(clamav=False, audit_entries=0))
        by_id = {(c["framework"], c["id"]): c
                 for c in snap["controls"]}
        self.assertEqual(by_id[("NIST CSF", "PR.PS-01")]["status"],
                         "unmet")
        self.assertEqual(by_id[("HIPAA", "164.312(b)")]["status"],
                         "unmet")

    def test_export_masks_identifiers_by_default(self):
        snap = compliance.build_snapshot(_state())
        device = {"device_id": "35a5dec5-3112-da21-92b8-5d23ff195cfc",
                  "mac": "a4:83:e7:1b:22:2f",
                  "ips_list": ["192.168.1.5"]}
        md = compliance.render_markdown(snap, device=device)
        self.assertIn("A4:83:••:••:••:2F", md)
        self.assertIn("192.••.••.5", md)
        self.assertNotIn("a4:83:e7:1b:22:2f", md)
        self.assertNotIn("35a5dec5-3112", md)
        self.assertNotIn("192.168.1.5", md)
        self.assertIn("Tope Badejo", md)
        self.assertIn("not an audit", md)
        unmasked = compliance.render_markdown(snap, device=device,
                                              mask=False)
        self.assertIn("192.168.1.5", unmasked)


if __name__ == "__main__":
    unittest.main()
