"""DEC-10 tests: Plugin Center enforcement, VPN depth (peer
management, transfer parsing, stale alerts, watchdog), scheduled
diagnostics + weekly report from real data, backup round-trip +
secret exclusion, and the two new diagnostics checks.

Everything runs against temporary data homes with injected
runners/fetchers — no network, no WireGuard tools, no owner
machine state."""

import json
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

from sentinelwall import backup as backup_mod
from sentinelwall import plugins as plugins_mod
from sentinelwall import reports as reports_mod
from sentinelwall.config import Config
from sentinelwall.diagnostics import Diagnostics
from sentinelwall.feedkeys import FeedKeys
from sentinelwall.firstrun import save_owner
from sentinelwall.store import Store
from sentinelwall.vpn import (VpnManager, format_bytes,
                              parse_transfer_bytes, parse_wg_show)

WG_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
WG_KEY2 = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
WG_KEY3 = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="

CLIENT_KEY = ("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=")


def make_config() -> Config:
    return Config(data_dir=Path(tempfile.mkdtemp()))


class Proc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def fake_vpn(cfg, store, wg_output="", up_rc=1) -> VpnManager:
    """A VpnManager with fake WireGuard tools: `wg show` returns
    wg_output, `wg-quick up` exits up_rc."""

    def run(argv, **kw):
        if "show" in argv:
            return Proc(0, wg_output)
        if "up" in argv:
            return Proc(up_rc, "", "Operation not permitted")
        return Proc(1, "")

    return VpnManager(cfg, store,
                      which=lambda name: f"/fake/{name}", run=run)


def import_office(vpn: VpnManager) -> str:
    text = ("[Interface]\n"
            f"PrivateKey = {CLIENT_KEY}\n"
            "Address = 10.8.0.2/32\n"
            "[Peer]\n"
            f"PublicKey = {WG_KEY}\n"
            "Endpoint = vpn.example.com:51820\n"
            "AllowedIPs = 0.0.0.0/0\n")
    return vpn.import_config("office", text)["name"]


class TestPluginCenter(unittest.TestCase):
    def test_defaults_all_on_and_persist(self):
        cfg = make_config()
        settings = plugins_mod.PluginSettings(cfg)
        for module in plugins_mod.MODULES:
            self.assertTrue(settings.enabled(module))
        settings.set_enabled("copilot", False)
        fresh = plugins_mod.PluginSettings(cfg)
        self.assertFalse(fresh.enabled("copilot"))
        self.assertTrue(fresh.enabled("replay"))

    def test_unknown_module_rejected(self):
        settings = plugins_mod.PluginSettings(make_config())
        with self.assertRaises(KeyError):
            settings.set_enabled("nope", True)
        with self.assertRaises(KeyError):
            settings.enabled("nope")

    def test_corrupt_settings_fall_back_to_defaults(self):
        cfg = make_config()
        (cfg.data_dir / "plugins.json").write_text("{broken")
        settings = plugins_mod.PluginSettings(cfg)
        self.assertTrue(settings.enabled("copilot"))

    def test_module_for_path(self):
        settings = plugins_mod.PluginSettings(make_config())
        self.assertEqual(settings.module_for_path("/copilot"),
                         "copilot")
        self.assertEqual(settings.module_for_path("/honeypot/import"),
                         "cowrie")
        self.assertEqual(settings.module_for_path("/report"),
                         "diagnostics-sched")
        self.assertIsNone(settings.module_for_path("/"))
        self.assertIsNone(settings.module_for_path("/plugins"))

    def test_status_reports_not_configured_reasons(self):
        cfg = make_config()
        status = {s["id"]: s
                  for s in plugins_mod.module_status(cfg)}
        # No Cowrie log exists in a fresh home: not configured,
        # with the reason from Cowrie itself.
        self.assertEqual(status["cowrie"]["state"],
                         "not-configured")
        self.assertTrue(status["cowrie"]["reason"])
        # Sync is off by default and the console is not deployed.
        self.assertEqual(status["hosted-sync"]["state"],
                         "not-configured")
        self.assertEqual(status["copilot"]["state"], "active")


class TestTransferParsing(unittest.TestCase):
    def test_parse_transfer_bytes(self):
        self.assertEqual(
            parse_transfer_bytes("1.00 MiB received, 512 KiB sent"),
            (1048576, 524288))
        self.assertEqual(parse_transfer_bytes("garbage"), None)

    def test_wg_show_carries_byte_counters(self):
        out = ("interface: wg0\n"
               "  public key: " + WG_KEY + "\n"
               "  listening port: 51820\n\n"
               "peer: " + WG_KEY2 + "\n"
               "  endpoint: 192.0.2.5:51820\n"
               "  allowed ips: 10.66.0.2/32\n"
               "  latest handshake: 30 seconds ago\n"
               "  transfer: 2.00 MiB received, 1.00 MiB sent\n")
        ifaces = parse_wg_show(out)
        peer = ifaces[0]["peers"][0]
        self.assertEqual(peer["transfer_received_bytes"], 2097152)
        self.assertEqual(peer["transfer_sent_bytes"], 1048576)
        self.assertEqual(peer["handshake_age_seconds"], 30)

    def test_format_bytes(self):
        self.assertEqual(format_bytes(None), "—")
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(2048), "2.00 KiB")


class TestPeerManagement(unittest.TestCase):
    def setUp(self):
        self.cfg = make_config()
        self.vpn = fake_vpn(self.cfg, Store(self.cfg.db_path))
        import_office(self.vpn)

    def test_add_and_remove_peer(self):
        self.vpn.add_peer("office", WG_KEY2, "10.8.0.9/32",
                          "peer.example.com:51820")
        peers = self.vpn.peers("office")
        self.assertEqual(len(peers), 2)
        added = [p for p in peers if p["public_key"] == WG_KEY2][0]
        self.assertEqual(added["allowed_ips"], "10.8.0.9/32")
        self.assertIsNone(added["handshake_age_seconds"])
        self.vpn.remove_peer("office", WG_KEY2)
        self.assertEqual(len(self.vpn.peers("office")), 1)

    def test_add_peer_validates_key_and_duplicates(self):
        with self.assertRaises(ValueError):
            self.vpn.add_peer("office", "not-a-key", "10.0.0.1/32")
        with self.assertRaises(ValueError):
            self.vpn.add_peer("office", WG_KEY, "10.0.0.1/32")

    def test_remove_last_peer_refused(self):
        with self.assertRaises(ValueError):
            self.vpn.remove_peer("office", WG_KEY)


WG_SHOW_STALE = ("interface: wg0\n"
                 "  public key: " + WG_KEY + "\n"
                 "  listening port: 51820\n\n"
                 "peer: " + WG_KEY + "\n"
                 "  endpoint: 192.0.2.5:51820\n"
                 "  allowed ips: 10.8.0.2/32\n"
                 "  latest handshake: 2 days, 3 hours ago\n"
                 "  transfer: 1.00 MiB received, 1.00 MiB sent\n")


class TestWatchdogAndStaleAlerts(unittest.TestCase):
    def _vpn(self, wg_output: str):
        cfg = make_config()
        store = Store(cfg.db_path)
        vpn = fake_vpn(cfg, store, wg_output=wg_output)
        import_office(vpn)
        return cfg, store, vpn

    def test_stale_peer_alerts_once(self):
        cfg, store, vpn = self._vpn(WG_SHOW_STALE)
        vpn.set_autoconnect(True, "office")
        raised = vpn.stale_handshake_alerts()
        self.assertEqual(len(raised), 1)
        # Second call: the open alert deduplicates.
        self.assertEqual(vpn.stale_handshake_alerts(), [])
        titles = [a["title"] for a in store.alerts()
                  if a["engine"] == "vpn"]
        self.assertEqual(len(titles), 1)

    def test_no_stale_alert_when_autoconnect_off(self):
        cfg, store, vpn = self._vpn(WG_SHOW_STALE)
        self.assertEqual(vpn.stale_handshake_alerts(), [])

    def test_watchdog_logs_refused_attempt_honestly(self):
        cfg = make_config()
        store = Store(cfg.db_path)
        vpn = fake_vpn(cfg, store, wg_output="", up_rc=1)
        import_office(vpn)
        vpn.set_autoconnect(True, "office")
        result = vpn.watchdog_tick()
        self.assertTrue(result["attempted"])
        self.assertFalse(result["ok"])
        audits = [a for a in store.audit_log()
                  if a["action"] == "vpn_watchdog_attempt"]
        self.assertEqual(len(audits), 1)
        self.assertFalse(json.loads(audits[0]["detail"])["ok"])

    def test_watchdog_quiet_when_interface_up(self):
        cfg, store, vpn = self._vpn(WG_SHOW_STALE)
        vpn.set_autoconnect(True, "office")
        result = vpn.watchdog_tick()
        self.assertFalse(result["attempted"])

    def test_handoff_card_has_no_private_key(self):
        cfg = make_config()
        # No wg binary exists in this sandbox, so the keypair
        # cannot be generated: the card must say so honestly
        # rather than invent a key.
        card = VpnManager(cfg).handoff_card()
        self.assertFalse(card["ok"])

        def run(argv, **kw):
            if "genkey" in argv:
                return Proc(0, WG_KEY3 + "\n")
            if "pubkey" in argv:
                return Proc(0, WG_KEY2 + "\n")
            return Proc(1, "")

        vpn = VpnManager(cfg, Store(cfg.db_path),
                         which=lambda name: f"/fake/{name}",
                         run=run)
        card = vpn.handoff_card()
        self.assertTrue(card["ok"])
        self.assertEqual(card["public_key"], WG_KEY2)
        self.assertIn(WG_KEY2, card["text"])
        # The generated private key never appears in the card.
        self.assertNotIn(WG_KEY3, card["text"])
        self.assertNotIn("PrivateKey", card["text"])


class TestReports(unittest.TestCase):
    def test_risk_snapshot_one_per_day(self):
        cfg = make_config()
        t0 = 1_767_225_600.0  # a fixed morning
        first = reports_mod.record_risk_snapshot(cfg, 70, [], now=t0)
        again = reports_mod.record_risk_snapshot(
            cfg, 72, [], now=t0 + 3600)
        history = reports_mod.load_risk_history(cfg)
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["score"], 72)
        self.assertEqual(history[0]["recordings"], 2)
        self.assertEqual(first["day"], again["day"])

    def test_report_counts_only_real_rows(self):
        cfg = make_config()
        store = Store(cfg.db_path)
        store.alert("dev", "high", "vpn", "A", "x", [])
        store.alert("dev", "low", "feeds", "B", "x", [])
        store.dns_log("dev", "bad.example", "blocked", "test")
        store.dns_log("dev", "good.example", "allowed", "test")
        report = reports_mod.build_weekly_report(cfg, store)
        self.assertEqual(report["alerts"]["total"], 2)
        self.assertEqual(report["alerts"]["by_engine"]["vpn"], 1)
        self.assertEqual(report["dns"]["blocked"], 1)
        self.assertEqual(report["dns"]["total"], 2)
        md = reports_mod.render_weekly_markdown(
            report, device={"device_id": "abcdef123456"})
        self.assertIn("abcd••••••3456", md)
        self.assertIn("Total this week: **2**", md)

    def test_empty_report_is_honest(self):
        cfg = make_config()
        store = Store(cfg.db_path)
        report = reports_mod.build_weekly_report(cfg, store)
        self.assertEqual(report["alerts"]["total"], 0)
        md = reports_mod.render_weekly_markdown(report)
        self.assertIn("No snapshots recorded yet", md)

    def test_schedule_due_logic(self):
        cfg = make_config()
        schedule = reports_mod.DiagnosticsSchedule(cfg)
        self.assertFalse(schedule.due(1_000_000.0))
        schedule.save(True, "daily")
        self.assertTrue(schedule.due(1_000_000.0))
        schedule.mark_run(1_000_000.0)
        self.assertFalse(schedule.due(1_000_000.0 + 3600))
        self.assertTrue(schedule.due(1_000_000.0 + 90000))
        schedule.save(False, "daily")
        self.assertFalse(schedule.due(1_000_000.0 + 900000))

    def test_scheduled_run_alerts_once_on_failure(self):
        cfg = make_config()
        store = Store(cfg.db_path)

        def fake_run(self):
            return {"ran_at": time.time(), "results": [
                {"id": "dns", "state": "fail",
                 "title": "DNS round trip", "detail": "x",
                 "evidence": []},
                {"id": "feeds", "state": "pass",
                 "title": "Feeds", "detail": "x",
                 "evidence": []}],
                "summary": {"pass": 1, "fail": 1,
                            "not-available": 0},
                "plain_summary": "1 failing."}

        original = Diagnostics.run_all
        Diagnostics.run_all = fake_run
        try:
            first = reports_mod.run_scheduled_diagnostics(
                cfg, store)
            second = reports_mod.run_scheduled_diagnostics(
                cfg, store)
        finally:
            Diagnostics.run_all = original
        self.assertEqual(first["failed"], ["DNS round trip"])
        self.assertIsNotNone(first["alert_id"])
        self.assertIsNone(second["alert_id"])


class TestBackupRestore(unittest.TestCase):
    SECRET_KEY_VALUE = "feedkey-secret-value-12345"
    DEVICE_TOKEN = "device-token-abcdef"

    def _populated(self) -> Config:
        cfg = make_config()
        store = Store(cfg.db_path)
        save_owner(cfg, store, "Test Person", "test@example.com")
        store.upsert_device({"device_id": "dev-1",
                             "hostname": "testbox",
                             "os": "macOS", "os_version": "26",
                             "mac": "AA:BB:CC:DD:EE:FF",
                             "ips": '["192.168.1.5"]',
                             "agent_version": "0.3.0",
                             "enrolled_at": 1700000000.0,
                             "last_seen": 1700000000.0,
                             "token": self.DEVICE_TOKEN})
        store.alert("dev-1", "high", "vpn", "Kept alert", "x", [])
        (cfg.data_dir / "policies.json").write_text(
            json.dumps({"blocked_domains": ["bad.example"],
                        "blocked_networks": [], "blocked_apps": []}))
        FeedKeys(cfg).save("abusech", self.SECRET_KEY_VALUE)
        import_office(VpnManager(cfg, store))
        return cfg

    def test_round_trip_and_secret_exclusion(self):
        cfg = self._populated()
        result = backup_mod.export_backup(cfg)
        zip_path = Path(result["path"])
        blob = zip_path.read_bytes()
        # No secret material anywhere in the archive bytes.
        self.assertNotIn(self.SECRET_KEY_VALUE.encode(), blob)
        self.assertNotIn(self.DEVICE_TOKEN.encode(), blob)
        self.assertNotIn(CLIENT_KEY.encode(), blob)
        with zipfile.ZipFile(zip_path) as zf:
            names = zf.namelist()
            self.assertNotIn("feed-keys.json", names)
            self.assertFalse(any(n.startswith("vpn/")
                                 for n in names))
            manifest = json.loads(zf.read("manifest.json"))
            self.assertEqual(manifest["format"],
                             "sentinelwall-backup")
            device = json.loads(zf.read("device.json"))
            self.assertNotIn("token", device)

        fresh = make_config()
        outcome = backup_mod.restore_backup(fresh, str(zip_path))
        self.assertIn("owner.json", outcome["restored"])
        self.assertIn("sentinelwall.db", outcome["restored"])
        owner = json.loads(
            (fresh.data_dir / "owner.json").read_text())
        self.assertEqual(owner["email"], "test@example.com")
        restored_store = Store(fresh.db_path)
        self.assertEqual(len(restored_store.alerts()), 1)
        rows = [d for d in restored_store.devices()
                if d["device_id"] == "dev-1"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["token"], "")

    def test_restore_refuses_live_install(self):
        cfg = self._populated()
        zip_path = Path(backup_mod.export_backup(cfg)["path"])
        with self.assertRaises(ValueError):
            backup_mod.restore_backup(cfg, str(zip_path))


class TestNewDiagnosticsChecks(unittest.TestCase):
    def _diag(self, cfg, store, **kw):
        return Diagnostics(cfg, store, **kw)

    def test_update_check_states(self):
        cfg = make_config()
        store = Store(cfg.db_path)
        from sentinelwall import __version__

        same = self._diag(
            cfg, store,
            manifest_fetcher=lambda: {"version": __version__})
        self.assertEqual(same.check_update()["state"], "pass")
        newer = self._diag(
            cfg, store,
            manifest_fetcher=lambda: {"version": "99.0.0"})
        result = newer.check_update()
        self.assertEqual(result["state"], "fail")
        self.assertIn("99.0.0", result["detail"])
        offline = self._diag(cfg, store,
                             manifest_fetcher=lambda: None)
        result = offline.check_update()
        self.assertEqual(result["state"], "not-available")
        self.assertNotIn("up to date", result["detail"].lower()
                         .replace("does not guess 'up to date'", ""))

    def test_new_checks_registered(self):
        self.assertIn("check_dns_leak", Diagnostics.CHECKS)
        self.assertIn("check_update", Diagnostics.CHECKS)


CONSOLE_SCRIPT = r"""
import os, sys, threading, urllib.request, urllib.parse
sys.path.insert(0, os.environ["SW_ROOT"])
import console.app as console
from http.server import ThreadingHTTPServer

console.CTX.complete_signin("Test Person", "test@example.com")
server = ThreadingHTTPServer(("127.0.0.1", 0), console.Handler)
port = server.server_address[1]
threading.Thread(target=server.serve_forever, daemon=True).start()

def get(path):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}",
                                timeout=5) as resp:
        return resp.read().decode()

def post(path, data):
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=body, method="POST")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.read().decode()

# Copilot renders while its module is on.
assert "Copilot — check this message" in get("/copilot")
# The tour card shows until dismissed, then stays dismissed.
assert "Start here" in get("/")
post("/tour/dismiss", {})
assert "Start here" not in get("/"), "tour dismissal did not persist"
# Turn copilot OFF through the Plugin Center's own action.
post("/plugins/toggle", {"module": "copilot", "enabled": "0"})
refused = get("/copilot")
assert "turned off" in refused, "disabled module page did not refuse"
refused_post = post("/copilot/check", {"text": "hello"})
assert "turned off" in refused_post, "disabled module action did not refuse"
# Core pages and the Plugin Center itself are never gated.
assert "Plugin Center" in get("/plugins")
assert "Device Zero" in get("/")
# Turning it back on restores the page.
post("/plugins/toggle", {"module": "copilot", "enabled": "1"})
assert "Copilot — check this message" in get("/copilot")
print("dec10-console OK")
"""


class TestConsoleEnforcement(unittest.TestCase):
    def test_plugin_enforcement_and_tour_over_http(self):
        import os
        import subprocess as sp

        tmp = Path(tempfile.mkdtemp())
        env = dict(os.environ)
        env["SENTINELWALL_HOME"] = str(tmp)
        env["SW_ROOT"] = str(Path(__file__).resolve().parent.parent)
        proc = sp.run([sys.executable, "-c", CONSOLE_SCRIPT],
                      capture_output=True, text=True, timeout=60,
                      env=env)
        self.assertEqual(proc.returncode, 0,
                         proc.stdout + proc.stderr)
        self.assertIn("dec10-console OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
