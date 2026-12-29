"""Tests for the RAT guard combination rule and the pf dry-run driver."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall.pf import PfDriver, render_anchor_rules  # noqa: E402
from sentinelwall.ratguard import match_path, match_process  # noqa: E402


class TestRatGuard(unittest.TestCase):
    def test_screenconnect_combination_match(self):
        m = match_process(
            "connectwisecontrol-acme123",
            path="/Applications/connectwisecontrol-acme123.app",
            bundle_id="com.screenconnect.client.access",
            signer="K8M3XDZV9Y")
        self.assertIsNotNone(m)
        self.assertGreaterEqual(len(m.indicators), 2)
        self.assertIn("ScreenConnect", m.signature)

    def test_single_indicator_never_convicts(self):
        # A process merely NAMED AnyDesk, with no path/bundle/signer
        # corroboration, must not match — one string never convicts.
        m = match_process("AnyDesk")
        self.assertIsNone(m)

    def test_installer_path_match(self):
        m = match_path("/Users/test/Downloads/AnyDesk.app")
        self.assertIsNotNone(m)
        self.assertIn("AnyDesk", m.signature)

    def test_innocent_path_no_match(self):
        self.assertIsNone(match_path("/Users/test/Downloads/report.pdf"))
        self.assertIsNone(match_path("/Applications/Safari.app"))


class TestPfDriver(unittest.TestCase):
    def test_render_rules(self):
        text = render_anchor_rules({"198.51.100.9"})
        self.assertIn("table <sentinelwall_block>", text)
        self.assertIn("198.51.100.9", text)
        self.assertIn("block drop in quick", text)

    def test_dry_run_never_applies(self):
        result = PfDriver().apply("/tmp/anchor.txt", apply=False)
        self.assertFalse(result.applied)
        self.assertTrue(result.dry_run)
        self.assertTrue(result.commands)

    def test_apply_unavailable_platform_is_honest(self):
        driver = PfDriver()
        if not driver.available():
            result = driver.apply("/tmp/anchor.txt", apply=True)
            self.assertFalse(result.applied)
            self.assertIn("not available", result.reason)


if __name__ == "__main__":
    unittest.main()
