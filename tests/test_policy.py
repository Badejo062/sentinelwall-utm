"""Tests for the policy compiler: plain rule → DNS + pf entries."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall.pf import render_anchor_rules          # noqa: E402
from sentinelwall.policy import (PolicyParseError, PolicyRule,  # noqa: E402
                                 PolicySet, parse_natural_rule)


class TestPolicyCompiler(unittest.TestCase):
    def test_block_domain_on_this_mac(self):
        rule = parse_natural_rule("block facebook.com on this mac")
        self.assertEqual(rule.action, "block")
        self.assertEqual(rule.target_type, "domain")
        self.assertEqual(rule.target, "facebook.com")

    def test_block_ip(self):
        rule = parse_natural_rule("block ip 203.0.113.7")
        self.assertEqual(rule.target_type, "ip")
        self.assertEqual(rule.target, "203.0.113.7")

    def test_unparseable_is_refused_never_guessed(self):
        with self.assertRaises(PolicyParseError):
            parse_natural_rule("make the internet safer please")
        with self.assertRaises(PolicyParseError):
            parse_natural_rule("block not a domain!!")
        with self.assertRaises(PolicyParseError):
            parse_natural_rule("")

    def test_compile_to_dns_and_pf(self):
        ps = PolicySet(device_id="dev-1", rules=[
            PolicyRule("block", "domain", "facebook.com"),
            PolicyRule("block", "ip", "203.0.113.7"),
            PolicyRule("allow", "domain", "facebook.com"),
        ])
        # An explicit allow wins over the block for the same domain.
        self.assertEqual(ps.to_dns_entries(), set())
        ps.rules = ps.rules[:2]
        self.assertEqual(ps.to_dns_entries(), {"facebook.com"})
        pf_text = render_anchor_rules(ps.to_pf_table_entries())
        self.assertIn("facebook.com", pf_text)
        self.assertIn("203.0.113.7", pf_text)
        self.assertIn("block drop out quick", pf_text)


if __name__ == "__main__":
    unittest.main()
