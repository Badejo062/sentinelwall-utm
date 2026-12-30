"""Tests for DEC-07 identifier masking: the pure mask functions, and
the console contract — the default dashboard HTML carries masked
identifiers and NOT the full values; the /api/identity reveal
endpoint is the only response with full values."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall.masking import (  # noqa: E402
    mask_device_id, mask_identity, mask_ip, mask_mac)


class TestMaskFunctions(unittest.TestCase):
    def test_mac_format(self):
        self.assertEqual(mask_mac("a4:83:e7:1b:22:2f"),
                         "A4:83:••:••:••:2F")
        self.assertEqual(mask_mac("A4-83-E7-1B-22-2F"),
                         "A4:83:••:••:••:2F")

    def test_mac_short_input_fully_hidden(self):
        self.assertNotIn("a4", mask_mac("a4:83").lower())
        self.assertEqual(mask_mac(""), "—")
        self.assertEqual(mask_mac(None), "—")

    def test_device_id_format(self):
        masked = mask_device_id("35a5dec5-3112-da21-92b8-5d23ff195cfc")
        self.assertTrue(masked.startswith("35a5"))
        self.assertTrue(masked.endswith("5cfc"))
        self.assertNotIn("dec5-3112", masked)
        self.assertNotIn("95cf", mask_device_id("short"))

    def test_ip_format(self):
        self.assertEqual(mask_ip("192.168.1.5"), "192.••.••.5")
        self.assertEqual(mask_ip("10.0.0.254"), "10.••.••.254")
        v6 = mask_ip("fe80::1a2b:3c4d:5e6f")
        self.assertTrue(v6.startswith("fe80:"))
        self.assertNotIn("1a2b", v6)
        self.assertEqual(mask_ip(""), "—")
        self.assertEqual(mask_ip("not-an-ip"), "••••••")

    def test_mask_identity_leaves_original_alone(self):
        device = {"device_id": "35a5dec5-3112-da21-92b8-5d23ff195cfc",
                  "mac": "a4:83:e7:1b:22:2f",
                  "ips": json.dumps(["192.168.1.5"])}
        shown = mask_identity(device)
        self.assertEqual(shown["ips"], "192.••.••.5")
        self.assertEqual(device["mac"], "a4:83:e7:1b:22:2f")


CONSOLE_SCRIPT = r"""
import json, os, sys, threading, urllib.request
sys.path.insert(0, os.environ["SW_ROOT"])
import console.app as console
from http.server import ThreadingHTTPServer

console.CTX.complete_signin("Test Person", "test@example.com")
device = console.CTX.device
server = ThreadingHTTPServer(("127.0.0.1", 0), console.Handler)
port = server.server_address[1]
threading.Thread(target=server.serve_forever, daemon=True).start()

def get(path):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}",
                                timeout=5) as resp:
        return resp.read().decode()

html = get("/")
full_mac = device["mac"]
full_id = device["device_id"]
full_ips = json.loads(device["ips"] or "[]")
assert full_mac not in html, "full MAC leaked into default HTML"
assert full_id not in html, "full device ID leaked into default HTML"
for ip in full_ips:
    assert ip not in html, f"full IP {ip} leaked into default HTML"
from sentinelwall.masking import mask_mac, mask_device_id
assert mask_mac(full_mac) in html, "masked MAC missing"
assert mask_device_id(full_id) in html, "masked device ID missing"
assert "Show full details" in html, "reveal control missing"

identity = json.loads(get("/api/identity"))
assert identity["mac"] == full_mac, "reveal endpoint must return full MAC"
assert identity["device_id"] == full_id
assert identity["ips"] == full_ips
server.shutdown()
print("console-masking OK")
"""


class TestConsoleMasking(unittest.TestCase):
    def test_dashboard_masked_and_reveal_endpoint(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            env = dict(os.environ)
            env["SENTINELWALL_HOME"] = str(tmp)
            env["SW_ROOT"] = str(Path(__file__).resolve().parent.parent)
            proc = subprocess.run(
                [sys.executable, "-c", CONSOLE_SCRIPT],
                capture_output=True, text=True, timeout=60, env=env)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertIn("console-masking OK", proc.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
