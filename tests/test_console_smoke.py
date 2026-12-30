"""Console smoke tests: every page renders after sign-in, in a
fresh data home (subprocess, like the packaging tests). Catches
template/format errors in pages the feature tests do not visit."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = r"""
import os, sys
sys.path.insert(0, os.environ["SW_ROOT"])
import console.app as console
console.CTX.complete_signin("Test Person", "test@example.com")
pages = {
    "dashboard": console.page_dashboard,
    "alerts": console.page_alerts,
    "quarantine": console.page_quarantine,
    "policies": console.page_policies,
    "feeds": console.page_feeds,
    "dns": console.page_dns,
    "vpn": console.page_vpn,
    "diagnostics": console.page_diagnostics,
    "antivirus": console.page_antivirus,
    "enforcement": console.page_enforcement,
    "settings": console.page_settings,
    "honeypot": console.page_honeypot,
    "copilot": console.page_copilot,
    "scamwatch": console.page_scamwatch,
    "compliance": console.page_compliance,
    "plugins": console.page_plugins,
    "report": console.page_report,
    "backup": console.page_backup,
}
for name, fn in pages.items():
    html = fn().decode()
    assert "SentinelWall" in html, name
assert "Attack Replay" in console.page_replay({}).decode()
# A seeded alert makes the replay detail + copilot help render too.
aid = console.CTX.store.alert(console.CTX.device_id, "high",
                              "honeypot", "Smoke alert",
                              "Explanation.", ["evidence"])
detail = console.page_replay({"incident": str(aid)}).decode()
assert "Smoke alert" in detail
print("console-smoke OK")
"""


class TestConsoleSmoke(unittest.TestCase):
    def test_all_pages_render(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            env = dict(os.environ)
            env["SENTINELWALL_HOME"] = str(tmp)
            env["SW_ROOT"] = str(Path(__file__).resolve().parent.parent)
            proc = subprocess.run([sys.executable, "-c", SCRIPT],
                                  capture_output=True, text=True,
                                  timeout=60, env=env)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertIn("console-smoke OK", proc.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
