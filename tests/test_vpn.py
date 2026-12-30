"""Tests for the DEC-06 VPN module: config import/parsing, `wg show`
status detection (real-state logic over faked tool output), keypair
generation with a fake `wg`, connect/disconnect privilege honesty,
and kill-switch rule generation."""

import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall import vpn  # noqa: E402
from sentinelwall.config import Config  # noqa: E402
from sentinelwall.store import Store  # noqa: E402

GOOD_CONF = """\
[Interface]
PrivateKey = YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.0.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0
"""

WG_SHOW_CONNECTED = """\
interface: wg0
  public key: xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
  private key: (hidden)
  listening port: 51820

peer: YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
  endpoint: 203.0.113.7:51820
  allowed ips: 0.0.0.0/0
  latest handshake: 1 minute, 20 seconds ago
  transfer: 1.23 MiB received, 4.56 MiB sent
"""

WG_SHOW_STALE = WG_SHOW_CONNECTED.replace(
    "1 minute, 20 seconds ago", "3 hours, 2 minutes ago")


class Proc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def fake_which_factory(present=("wg", "wg-quick")):
    def fake_which(name):
        return f"/fake/{name}" if name in present else None
    return fake_which


class TestParseConfig(unittest.TestCase):
    def test_valid_config(self):
        parsed = vpn.parse_config(GOOD_CONF)
        self.assertEqual(parsed["peers"][0]["endpoint"],
                         "vpn.example.com:51820")
        summary = vpn.config_summary(parsed)
        self.assertEqual(summary["endpoint"], "vpn.example.com:51820")
        self.assertEqual(summary["addresses"], "10.0.0.2/32")
        # The summary must never carry the private key.
        self.assertNotIn("YAnz5TF", json.dumps(summary))

    def test_rejects_non_wireguard_files(self):
        for bad in ["", "[Peer]\nPublicKey = x\nEndpoint = h:1\n",
                    "[Interface]\nAddress = 10.0.0.2/32\n\n[Peer]\n"
                    "PublicKey = x\nEndpoint = h:1\n",
                    "[Interface]\nPrivateKey = k\n"]:
            with self.assertRaises(ValueError):
                vpn.parse_config(bad)


class TestHandshakeParsing(unittest.TestCase):
    def test_ages(self):
        self.assertEqual(vpn.parse_handshake_age("45 seconds ago"), 45)
        self.assertEqual(
            vpn.parse_handshake_age("1 minute, 20 seconds ago"), 80)
        self.assertEqual(
            vpn.parse_handshake_age("3 hours, 2 minutes ago"), 10920)
        self.assertIsNone(vpn.parse_handshake_age("a while ago"))


class VpnCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.config = Config(self.tmp)
        self.store = Store(self.config.db_path)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def manager(self, which=None, run=None):
        return vpn.VpnManager(self.config, self.store,
                              which=which or fake_which_factory(),
                              run=run or (lambda argv, **kw: Proc()))


class TestImport(VpnCase):
    def test_import_stores_0600_and_hides_key(self):
        mgr = self.manager()
        result = mgr.import_config("Office VPN", GOOD_CONF)
        self.assertEqual(result["name"], "Office-VPN")
        conf = self.tmp / "vpn" / "Office-VPN.conf"
        self.assertTrue(conf.exists())
        self.assertEqual(stat.S_IMODE(os.stat(conf).st_mode), 0o600)
        listed = mgr.configs()
        self.assertEqual(listed[0]["endpoint"], "vpn.example.com:51820")
        self.assertNotIn("YAnz5TF", json.dumps(listed))
        actions = [r["action"] for r in self.store.audit_log()]
        self.assertIn("vpn_config_imported", actions)
        # The audit trail must not contain the private key either.
        self.assertNotIn("YAnz5TF", json.dumps(self.store.audit_log()))

    def test_import_rejects_bad_config(self):
        mgr = self.manager()
        with self.assertRaises(ValueError):
            mgr.import_config("bad", "not a wireguard file")


class TestStatus(VpnCase):
    def test_not_installed_is_honest(self):
        mgr = self.manager(which=fake_which_factory(present=()))
        status = mgr.status()
        self.assertEqual(status["state"], "not installed")
        self.assertIn("does not simulate", status["detail"])

    def test_disconnected_when_no_interface(self):
        mgr = self.manager(run=lambda argv, **kw: Proc(stdout=""))
        self.assertEqual(mgr.status()["state"], "disconnected")

    def test_connected_needs_recent_handshake(self):
        mgr = self.manager(
            run=lambda argv, **kw: Proc(stdout=WG_SHOW_CONNECTED))
        status = mgr.status()
        self.assertEqual(status["state"], "connected")
        self.assertEqual(status["interface"], "wg0")

    def test_stale_handshake_is_not_connected(self):
        mgr = self.manager(
            run=lambda argv, **kw: Proc(stdout=WG_SHOW_STALE))
        status = mgr.status()
        self.assertTrue(status["state"].startswith("interface up"))
        self.assertNotEqual(status["state"], "connected")


class TestKeypair(VpnCase):
    def test_generate_with_fake_wg(self):
        def run(argv, timeout=20, input_text=None):
            if argv[1] == "genkey":
                return Proc(stdout="PRIVATEKEYVALUE=\n")
            if argv[1] == "pubkey":
                assert input_text == "PRIVATEKEYVALUE="
                return Proc(stdout="PUBLICKEYVALUE=\n")
            return Proc()
        mgr = self.manager(run=run)
        result = mgr.generate_keypair()
        self.assertTrue(result["ok"])
        self.assertEqual(result["public_key"], "PUBLICKEYVALUE=")
        self.assertNotIn("PRIVATEKEYVALUE", json.dumps(result))
        self.assertEqual(mgr.client_public_key(), "PUBLICKEYVALUE=")
        mode = stat.S_IMODE(os.stat(self.tmp / "vpn" / "client.key").st_mode)
        self.assertEqual(mode, 0o600)

    def test_generate_without_wg_is_honest(self):
        mgr = self.manager(which=fake_which_factory(present=()))
        result = mgr.generate_keypair()
        self.assertFalse(result["ok"])
        self.assertIn("not installed", result["reason"])


class TestConnect(VpnCase):
    def setUp(self):
        super().setUp()
        self.mgr = None

    def _mgr_with_conf(self, run):
        mgr = self.manager(run=run)
        mgr.import_config("office", GOOD_CONF)
        return mgr

    def test_connect_success(self):
        mgr = self._mgr_with_conf(lambda argv, **kw: Proc(stdout="ok"))
        self.assertTrue(mgr.connect("office")["ok"])

    def test_connect_refusal_names_admin_step(self):
        def run(argv, **kw):
            return Proc(returncode=1, stderr="Operation not permitted")
        mgr = self._mgr_with_conf(run)
        result = mgr.connect("office")
        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_admin"])
        self.assertTrue(result["command"].startswith("sudo "))

    def test_connect_unknown_config(self):
        mgr = self.manager()
        self.assertFalse(mgr.connect("nope")["ok"])


class TestKillSwitch(VpnCase):
    def test_preview_rules(self):
        mgr = self.manager()
        mgr.import_config("office", GOOD_CONF)
        preview = mgr.kill_switch_preview("office", "utun3")
        self.assertTrue(preview["ok"])
        self.assertTrue(preview["dry_run"])
        self.assertFalse(preview["applied"])
        self.assertIn("block drop out all", preview["rules"])
        self.assertIn("vpn.example.com port 51820", preview["rules"])
        self.assertIn("on utun3", preview["rules"])

    def test_preview_unknown_config(self):
        mgr = self.manager()
        self.assertFalse(mgr.kill_switch_preview("nope")["ok"])


if __name__ == "__main__":
    unittest.main()
