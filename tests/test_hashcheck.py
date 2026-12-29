"""Tests for the SHA-256 hash checker."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall.hashcheck import HashChecker, sha256_bytes, sha256_file  # noqa: E402


class TestHashCheck(unittest.TestCase):
    def test_known_bad_and_clean(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.bin"
            bad.write_bytes(b"pretend malware payload")
            digest = sha256_file(bad)
            self.assertEqual(digest, sha256_bytes(b"pretend malware payload"))
            checker = HashChecker({digest})
            found_digest, is_bad = checker.check_file(bad)
            self.assertEqual(found_digest, digest)
            self.assertTrue(is_bad)

            good = Path(td) / "good.bin"
            good.write_bytes(b"harmless notes")
            _, is_bad2 = checker.check_file(good)
            self.assertFalse(is_bad2)


if __name__ == "__main__":
    unittest.main()
