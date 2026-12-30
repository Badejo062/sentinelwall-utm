"""DEC-09 tests: guided VPN setup state machine, device-to-device
peer-pair generation/completion (no private key ever crosses),
auto-connect, full/split tunnel mode switching, and the kill
switch apply + read-back path."""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall import vpn  # noqa: E402
from sentinelwall.config import Config  # noqa: E402
from sentinelwall.pf import ApplyResult  # noqa: E402
from sentinelwall.store import Store  # noqa: E402

LOCAL_PRIV = "LOCALPRIV4TEKEYAAAAAAAAAAAAAAAAAAAAAAAAAA="
LOCAL_PUB = "LOCALPUBLICKEYBBBBBBBBBBBBBBBBBBBBBBBBBBB="
OTHER_PRIV = "OTHERPRIV4TEKEYCCCCCCCCCCCCCCCCCCCCCCCCCC="
OTHER_PUB = "OTHERPUBLICKEYDDDDDDDDDDDDDDDDDDDDDDDDDDD="
PEER_PUB = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="

GOOD_CONF = """\
[Interface]
PrivateKey = YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.0.0.2/32

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
Endpoint = vpn.example.com:51820
AllowedIPs = 10.0.0.0/24
"""

WG_SHOW_CONNECTED = """\
interface: wg0
  public key: xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
  private key: (hidden)
  listening port: 51820

peer: YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
  endpoint: 203.0.113.7:51820
  allowed ips: 0.0.0.0/0
  latest handshake: 30 seconds ago
  transfer: 1.23 MiB received, 4.56 MiB sent
"""


class Proc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def which_factory(present=("wg", "wg-quick")):
    def fake_which(name):
        return f"/fake/{name}" if name in present else None
    return fake_which


def keypair_run(priv, pub, show=""):
    def run(argv, timeout=20, input_text=None):
        if argv[1] == "genkey":
            return Proc(stdout=priv + "\n")
        if argv[1] == "pubkey":
            return Proc(stdout=pub + "\n")
        if argv[1] == "show":
            return Proc(stdout=show)
        return Proc()
    return run


class CompletionCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.config = Config(self.tmp)
        self.store = Store(self.config.db_path)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def manager(self, which=None, run=None, pf_driver=None):
        return vpn.VpnManager(
            self.config, self.store,
            which=which or which_factory(),
            run=run or keypair_run(LOCAL_PRIV, LOCAL_PUB),
            pf_driver=pf_driver)


class TestSetupState(CompletionCase):
    def test_no_tools_is_step_one(self):
        mgr = self.manager(which=which_factory(present=()))
        state = mgr.setup_state()
        steps = {s["id"]: s for s in state["steps"]}
        self.assertEqual(steps["tools"]["state"], "current")
        self.assertIn("wireguard", steps["tools"]["action"].lower())
        self.assertEqual(state["next_step"], "tools")

    def test_tools_then_configuration(self):
        mgr = self.manager()
        state = mgr.setup_state()
        steps = {s["id"]: s for s in state["steps"]}
        self.assertEqual(steps["tools"]["state"], "done")
        self.assertEqual(steps["configuration"]["state"], "current")

    def test_imported_config_advances_to_connect(self):
        mgr = self.manager()
        mgr.import_config("office", GOOD_CONF)
        state = mgr.setup_state()
        steps = {s["id"]: s for s in state["steps"]}
        self.assertEqual(steps["configuration"]["state"], "done")
        self.assertEqual(steps["peer"]["state"], "done")
        self.assertEqual(steps["connect"]["state"], "current")
        self.assertEqual(steps["verify"]["state"], "todo")

    def test_connected_only_with_fresh_handshake(self):
        mgr = self.manager(run=keypair_run(LOCAL_PRIV, LOCAL_PUB,
                                           show=WG_SHOW_CONNECTED))
        mgr.import_config("office", GOOD_CONF)
        state = mgr.setup_state()
        steps = {s["id"]: s for s in state["steps"]}
        self.assertEqual(steps["connect"]["state"], "done")
        self.assertEqual(steps["verify"]["state"], "done")
        self.assertIsNone(state["next_step"])


class TestPeerPair(CompletionCase):
    def test_pair_generation_is_key_safe(self):
        mgr = self.manager()
        result = mgr.generate_peer_pair("Windows PC")
        self.assertTrue(result["ok"])
        self.assertEqual(result["local_address"], "10.66.0.1")
        self.assertEqual(result["peer_address"], "10.66.0.2")
        # The local config holds THIS machine's private key…
        local_text = (self.tmp / "vpn" / f"{result['name']}.conf") \
            .read_text()
        self.assertIn(LOCAL_PRIV, local_text)
        # …the hand-off NEVER does. It carries the placeholder and
        # this machine's PUBLIC key only.
        peer_text = result["peer_config_text"]
        self.assertIn(vpn.PRIVATE_KEY_PLACEHOLDER, peer_text)
        self.assertIn(LOCAL_PUB, peer_text)
        self.assertNotIn(LOCAL_PRIV, peer_text)
        self.assertNotIn("PrivateKey = " + LOCAL_PRIV, peer_text)
        # Nothing secret-shaped leaks into the result dict either.
        self.assertNotIn(LOCAL_PRIV, json.dumps(result))
        # The local side parses (endpoint optional) and points at
        # the peer's tunnel address only.
        parsed = vpn.parse_config(local_text, require_endpoint=False)
        self.assertEqual(parsed["peers"][0]["allowedips"],
                         "10.66.0.2/32")
        # Hand-off is re-readable later from storage.
        self.assertEqual(mgr.peer_config_text(result["name"]),
                         peer_text)

    def test_addresses_never_reused(self):
        mgr = self.manager()
        first = mgr.generate_peer_pair("PC One")
        second = mgr.generate_peer_pair("PC Two")
        self.assertEqual(
            (first["local_address"], first["peer_address"]),
            ("10.66.0.1", "10.66.0.2"))
        self.assertEqual(
            (second["local_address"], second["peer_address"]),
            ("10.66.0.3", "10.66.0.4"))

    def test_existing_tunnel_address_is_skipped(self):
        mgr = self.manager()
        mgr.import_config("taken", GOOD_CONF.replace(
            "Address = 10.0.0.2/32", "Address = 10.66.0.1/32"))
        result = mgr.generate_peer_pair("Windows PC")
        self.assertEqual(result["local_address"], "10.66.0.2")
        self.assertEqual(result["peer_address"], "10.66.0.3")

    def test_duplicate_pair_name_refused(self):
        mgr = self.manager()
        mgr.generate_peer_pair("Windows PC")
        with self.assertRaises(ValueError):
            mgr.generate_peer_pair("Windows PC")

    def test_bad_peer_key_refused(self):
        mgr = self.manager()
        with self.assertRaises(ValueError):
            mgr.generate_peer_pair("PC", peer_public_key="not-a-key")

    def test_pair_without_wg_is_honest(self):
        mgr = self.manager(which=which_factory(present=()))
        result = mgr.generate_peer_pair("Windows PC")
        self.assertFalse(result["ok"])
        self.assertIn("not installed", result["reason"])


class TestPeerCompletion(CompletionCase):
    def _handoff(self):
        maker = self.manager()
        return maker.generate_peer_pair("Windows PC")[
            "peer_config_text"]

    def _other_manager(self):
        tmp2 = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp2, True)
        config2 = Config(tmp2)
        store2 = Store(config2.db_path)
        return vpn.VpnManager(
            config2, store2, which=which_factory(),
            run=keypair_run(OTHER_PRIV, OTHER_PUB)), tmp2

    def test_completion_inserts_own_key_only(self):
        other, tmp2 = self._other_manager()
        result = other.complete_peer_config("pair-mac",
                                            self._handoff())
        text = (tmp2 / "vpn" / "pair-mac.conf").read_text()
        self.assertIn(OTHER_PRIV, text)
        self.assertNotIn(vpn.PRIVATE_KEY_PLACEHOLDER, text)
        self.assertNotIn(LOCAL_PRIV, text)
        self.assertEqual(result["name"], "pair-mac")

    def test_foreign_private_key_refused(self):
        other, _ = self._other_manager()
        poisoned = self._handoff().replace(
            vpn.PRIVATE_KEY_PLACEHOLDER, LOCAL_PRIV)
        with self.assertRaises(ValueError):
            other.complete_peer_config("pair-mac", poisoned)
        self.assertEqual(other.configs(), [])

    def test_non_handoff_refused(self):
        other, _ = self._other_manager()
        with self.assertRaises(ValueError):
            other.complete_peer_config("x", GOOD_CONF)


class TestSetPeerPublicKey(CompletionCase):
    def test_fill_and_validate(self):
        mgr = self.manager()
        pair = mgr.generate_peer_pair("Windows PC")
        text = (self.tmp / "vpn" / f"{pair['name']}.conf").read_text()
        self.assertIn(vpn.PUBLIC_KEY_PLACEHOLDER, text)
        mgr.set_peer_public_key(pair["name"], PEER_PUB)
        text = (self.tmp / "vpn" / f"{pair['name']}.conf").read_text()
        self.assertIn(PEER_PUB, text)
        self.assertNotIn(vpn.PUBLIC_KEY_PLACEHOLDER, text)
        with self.assertRaises(ValueError):
            mgr.set_peer_public_key(pair["name"], "short")


class TestAutoconnect(CompletionCase):
    def test_default_off_and_attempt_noop(self):
        mgr = self.manager()
        self.assertFalse(mgr.autoconnect_settings()["enabled"])
        self.assertFalse(mgr.autoconnect_attempt()["attempted"])

    def test_enable_requires_known_config(self):
        mgr = self.manager()
        with self.assertRaises(ValueError):
            mgr.set_autoconnect(True, "ghost")
        mgr.import_config("office", GOOD_CONF)
        settings = mgr.set_autoconnect(True, "office")
        self.assertTrue(settings["enabled"])
        self.assertEqual(settings["config"], "office")

    def test_attempt_connects_when_enabled(self):
        calls = []

        def run(argv, timeout=20, input_text=None):
            calls.append(argv)
            if argv[1] == "show":
                return Proc(stdout="")
            return Proc(stdout="ok")
        mgr = self.manager(run=run)
        mgr.import_config("office", GOOD_CONF)
        mgr.set_autoconnect(True, "office")
        result = mgr.autoconnect_attempt()
        self.assertTrue(result["attempted"])
        self.assertTrue(result["ok"])
        self.assertTrue(any(c[1] == "up" for c in calls
                            if len(c) > 1))

    def test_attempt_skips_when_interface_up(self):
        mgr = self.manager(run=keypair_run(LOCAL_PRIV, LOCAL_PUB,
                                           show=WG_SHOW_CONNECTED))
        mgr.import_config("office", GOOD_CONF)
        mgr.set_autoconnect(True, "office")
        result = mgr.autoconnect_attempt()
        self.assertFalse(result["attempted"])
        self.assertIn("already up", result["reason"])


class TestTunnelMode(CompletionCase):
    def test_full_split_round_trip(self):
        mgr = self.manager()
        mgr.import_config("office", GOOD_CONF)
        self.assertEqual(mgr.tunnel_mode("office"), "split")
        result = mgr.set_tunnel_mode("office", "full")
        self.assertTrue(result["changed"])
        self.assertEqual(mgr.tunnel_mode("office"), "full")
        back = mgr.set_tunnel_mode("office", "split")
        self.assertTrue(back["changed"])
        self.assertEqual(back["allowed_ips"], "10.0.0.0/24")
        self.assertEqual(mgr.tunnel_mode("office"), "split")

    def test_unrecorded_split_refused(self):
        mgr = self.manager()
        mgr.import_config("full", GOOD_CONF.replace(
            "AllowedIPs = 10.0.0.0/24", "AllowedIPs = 0.0.0.0/0"))
        self.assertEqual(mgr.tunnel_mode("full"), "full")
        with self.assertRaises(ValueError):
            mgr.set_tunnel_mode("full", "split")


class FakePf:
    def __init__(self, live_rules=None, apply_ok=True):
        self._live = live_rules
        self._apply_ok = apply_ok

    def current_rules(self):
        return self._live

    def apply(self, anchor_path, apply=False):
        if not apply:
            return ApplyResult(applied=False, dry_run=True,
                               commands=[], reason="dry-run")
        return ApplyResult(applied=self._apply_ok, dry_run=False,
                           commands=[["pfctl", "-a", "x"]],
                           reason="" if self._apply_ok
                           else "pfctl refused")


KS_RULES = ("block drop out all\n"
            "pass out on utun3 inet proto udp from any to "
            "198.51.100.7 port 51820\n")


class TestKillSwitchApply(CompletionCase):
    def test_state_from_readback(self):
        mgr = self.manager(pf_driver=FakePf(live_rules=None))
        self.assertEqual(mgr.kill_switch_state("utun3")["state"],
                         "cannot tell")
        mgr = self.manager(pf_driver=FakePf(live_rules=KS_RULES))
        self.assertEqual(mgr.kill_switch_state("utun3")["state"],
                         "applied")
        mgr = self.manager(pf_driver=FakePf(live_rules="pass all\n"))
        self.assertEqual(mgr.kill_switch_state("utun3")["state"],
                         "not applied")

    def test_apply_success_reports_verify(self):
        mgr = self.manager(pf_driver=FakePf(live_rules=KS_RULES,
                                            apply_ok=True))
        mgr.import_config("office", GOOD_CONF)
        result = mgr.kill_switch_apply("office", "utun3")
        self.assertTrue(result["applied"])
        self.assertEqual(result["verify"]["state"], "applied")
        self.assertIsNone(result["admin_command"])

    def test_apply_refusal_surfaces_admin_command(self):
        mgr = self.manager(pf_driver=FakePf(live_rules=None,
                                            apply_ok=False))
        mgr.import_config("office", GOOD_CONF)
        result = mgr.kill_switch_apply("office", "utun3")
        self.assertFalse(result["applied"])
        self.assertTrue(result["admin_command"].startswith("sudo "))
        self.assertIn("pfctl", result["admin_command"])
        self.assertEqual(result["verify"]["state"], "cannot tell")

    def test_off_command_reloads_policy_anchor(self):
        mgr = self.manager()
        cmd = mgr.kill_switch_off_command()
        self.assertTrue(cmd.startswith("sudo "))
        self.assertIn("pfctl", cmd)

    def test_interface_injection_refused(self):
        mgr = self.manager()
        mgr.import_config("office", GOOD_CONF)
        with self.assertRaises(ValueError):
            mgr.kill_switch_preview("office", "utun3; rm -rf /")

    def test_endpoint_injection_refused(self):
        mgr = self.manager()
        bad = GOOD_CONF.replace("Endpoint = vpn.example.com:51820",
                                "Endpoint = a.com:51820; evil")
        with self.assertRaises(ValueError):
            mgr.import_config("bad", bad)


if __name__ == "__main__":
    unittest.main()
