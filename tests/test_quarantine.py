"""Tests for the quarantine vault round-trip (SWL-105 evidence)."""

import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall.quarantine import Vault  # noqa: E402
from sentinelwall.store import Store      # noqa: E402


class TestQuarantine(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        self.store = Store(root / "test.db")
        self.vault = Vault(root / "vault", self.store)
        self.downloads = root / "Downloads"
        self.downloads.mkdir()

    def tearDown(self):
        self.td.cleanup()

    def _drop_file(self, name="support.pdf", content=b"%PDF-fake"):
        p = self.downloads / name
        p.write_bytes(content)
        return p

    def test_quarantine_manifest_round_trip(self):
        p = self._drop_file()
        item = self.vault.quarantine(
            p, engine="pdf-structure", verdict="Malicious-pattern PDF",
            evidence=["This PDF tries to run a program (/Launch)."])
        self.assertFalse(p.exists())                      # moved, not copied
        self.assertEqual(item["original_name"], "support.pdf")
        self.assertEqual(item["engine"], "pdf-structure")
        self.assertEqual(len(item["sha256"]), 64)
        self.assertIn("where_from", item)                 # may be None off macOS
        stored = self.vault.vault_dir / item["stored_name"]
        self.assertTrue(stored.exists())
        mode = stat.S_IMODE(os.stat(stored).st_mode)
        self.assertEqual(mode, 0)                         # permissions stripped
        self.assertEqual(self.vault.get(item["id"])["status"], "quarantined")

    def test_restore_returns_file(self):
        p = self._drop_file()
        item = self.vault.quarantine(p, "hash", "Known bad", ["evidence"])
        self.vault.restore(item["id"])
        self.assertTrue(p.exists())
        self.assertEqual(p.read_bytes(), b"%PDF-fake")
        self.assertEqual(self.vault.get(item["id"])["status"], "restored")

    def test_secure_delete_removes_file(self):
        p = self._drop_file()
        item = self.vault.quarantine(p, "clamav", "Signature match", ["e"])
        stored = self.vault.vault_dir / item["stored_name"]
        self.vault.secure_delete(item["id"])
        self.assertFalse(stored.exists())
        self.assertEqual(self.vault.get(item["id"])["status"], "deleted")

    def test_actions_are_audit_logged(self):
        p = self._drop_file()
        item = self.vault.quarantine(p, "hash", "Known bad", ["e"])
        self.vault.restore(item["id"])
        actions = [row["action"] for row in self.store.audit_log()]
        self.assertIn("file_quarantined", actions)
        self.assertIn("file_restored", actions)


if __name__ == "__main__":
    unittest.main()
