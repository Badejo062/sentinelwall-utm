"""Tests for Stage 6 (distribution readiness): make_dmg.sh dry-run
coverage in the same style as the other packaging scripts, the
MSIX manifest template's placeholder hygiene, and the honest
gates recorded in docs/DISTRIBUTION.md."""

import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASH = shutil.which("bash")


@unittest.skipUnless(BASH, "bash not available")
class TestMakeDmg(unittest.TestCase):
    def run_dry(self, *args):
        return subprocess.run(
            [BASH, str(ROOT / "app" / "make_dmg.sh"), "--dry-run",
             *[str(a) for a in args]],
            capture_output=True, text=True, timeout=60)

    def test_dry_run_writes_nothing(self):
        target = ROOT / "app" / "SentinelWall.dmg"
        existed_before = target.exists()
        proc = self.run_dry()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(target.exists(), existed_before)
        out = proc.stdout
        self.assertIn("hdiutil create", out)
        self.assertIn("SentinelWall.dmg", out)
        self.assertIn("Applications", out)
        # The dry run must carry the honest notarization note.
        self.assertIn("not Apple-notarized", out)

    def test_dry_run_custom_output(self):
        proc = self.run_dry("--output", "/tmp/elsewhere.dmg")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("/tmp/elsewhere.dmg", proc.stdout)
        self.assertFalse(Path("/tmp/elsewhere.dmg").exists())


class TestMsixTemplate(unittest.TestCase):
    def test_manifest_is_template_with_placeholders(self):
        text = (ROOT / "app" / "windows" / "AppxManifest.xml").read_text()
        self.assertIn("__PARTNER_CENTER_PACKAGE_IDENTITY_NAME__", text)
        self.assertIn("__WAVE2_WINDOWS_AGENT_EXECUTABLE__", text)
        self.assertIn("SKELETON, NOT A SUBMITTABLE PACKAGE", text)
        self.assertIn("SentinelWall UTM", text)

    def test_msix_doc_labels_groundwork(self):
        text = (ROOT / "app" / "windows" / "MSIX.md").read_text()
        self.assertIn("groundwork only", text)
        self.assertIn("Tope Badejo", text)


class TestDistributionDoc(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / "docs" / "DISTRIBUTION.md").read_text()

    def test_apple_gates_stated_honestly(self):
        self.assertIn("Developer ID", self.text)
        self.assertIn("notarization", self.text.lower())
        self.assertIn("$99/year", self.text)
        self.assertIn("owner's purchase", self.text)
        # The App Store must never be promised.
        self.assertIn("not assured", self.text)
        self.assertIn("entitlement application", self.text)

    def test_microsoft_and_update_sections(self):
        self.assertIn("Partner Center", self.text)
        self.assertIn("$19", self.text)
        self.assertIn("Sparkle", self.text)
        self.assertIn("deliberately NOT", self.text)
        self.assertIn("Tope Badejo", self.text)
        self.assertNotIn("Quee", self.text)


if __name__ == "__main__":
    unittest.main()
