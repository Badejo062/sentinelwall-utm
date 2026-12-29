"""Tests for blocklist parsing/matching and the DNS sinkhole handler."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall.dns_sinkhole import SinkholeServer, make_query, parse_query  # noqa: E402
from sentinelwall.feeds import Blocklist, parse_hosts, parse_urlhaus_csv  # noqa: E402

HOSTS_SAMPLE = """# StevenBlack sample
0.0.0.0 ads.example.net
0.0.0.0 tracker.badware.example
127.0.0.1 localhost
"""

URLHAUS_SAMPLE = """################################################################
# URLhaus CSV sample
################################################################
"1","2026-12-28 00:00:00","http://malware-drop.example/payload.exe","online","malware_download","","",""
"""


class TestBlocklist(unittest.TestCase):
    def setUp(self):
        self.bl = Blocklist()
        self.bl.add_feed("stevenblack", parse_hosts(HOSTS_SAMPLE))
        domains, _ = parse_urlhaus_csv(URLHAUS_SAMPLE)
        self.bl.add_feed("urlhaus", domains)
        self.bl.policy_domains = {"facebook.com"}

    def test_hosts_parsing(self):
        domains = parse_hosts(HOSTS_SAMPLE)
        self.assertIn("ads.example.net", domains)
        self.assertNotIn("localhost", domains)

    def test_urlhaus_parsing(self):
        domains, urls = parse_urlhaus_csv(URLHAUS_SAMPLE)
        self.assertIn("malware-drop.example", domains)
        self.assertEqual(len(urls), 1)

    def test_exact_and_subdomain_matching(self):
        self.assertEqual(self.bl.is_blocked("tracker.badware.example"),
                         (True, "stevenblack"))
        self.assertEqual(self.bl.is_blocked("cdn.tracker.badware.example"),
                         (True, "stevenblack"))
        self.assertEqual(self.bl.is_blocked("facebook.com"), (True, "policy"))
        self.assertEqual(self.bl.is_blocked("www.facebook.com"),
                         (True, "policy"))
        self.assertEqual(self.bl.is_blocked("example.org"), (False, None))


class TestSinkhole(unittest.TestCase):
    def setUp(self):
        bl = Blocklist()
        bl.policy_domains = {"facebook.com"}
        self.queries: list[tuple[str, str, str]] = []
        self.server = SinkholeServer(
            bl, port=0, forward=True,
            on_query=lambda d, v, s: self.queries.append((d, v, s)))

    def test_blocked_domain_gets_sinkhole_answer(self):
        query = make_query("www.facebook.com")
        resp = self.server.handle_packet(query)
        self.assertIsNotNone(resp)
        self.assertIn(b"\x00\x00\x00\x00", resp)  # 0.0.0.0 answer present
        self.assertEqual(self.queries[-1][1], "blocked")

    def test_allowed_domain_uses_upstream(self):
        query = make_query("example.org")
        fake = b"upstream-answer"
        resp = self.server.handle_packet(query, upstream_send=lambda d: fake)
        self.assertEqual(resp, fake)
        self.assertEqual(self.queries[-1][1], "allowed")

    def test_parse_query_round_trip(self):
        parsed = parse_query(make_query("sub.example.com", txid=0x99))
        self.assertEqual(parsed, (0x99, "sub.example.com", 1))


if __name__ == "__main__":
    unittest.main()
