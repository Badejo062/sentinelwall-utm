"""Wave 2 tests — the Windows application, exercised off Windows.

The Windows implementations (netsh generation, netstat/tasklist
parsing, ConsentStore diffing, Defender status parsing, MachineGuid
identity, WireGuard tunnel services) are tested here on Linux with
recorded fixtures and injected fakes behind the platform layer —
the same approach the macOS engines' tests use for pfctl/lsof.
The suite being green here proves the shared code and the Windows
logic; the DEC-02 parity run on the owner's actual Windows machine
is still pending and is the wave's exit criterion.
"""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall import enrollment, masking  # noqa: E402
from sentinelwall import platform as sw_platform  # noqa: E402
from sentinelwall.config import Config  # noqa: E402
from sentinelwall.policy import PolicyRule, PolicySet  # noqa: E402
from sentinelwall.platform import (  # noqa: E402
    windows_av, windows_connmon, windows_dns, windows_firewall,
    windows_identity, windows_privacy, windows_vpn,
)
from sentinelwall.platform.windows_av import WindowsAv  # noqa: E402
from sentinelwall.platform.windows_firewall import (  # noqa: E402
    WinFirewallDriver,
)
from sentinelwall.vpn import VpnManager  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
GUID = "9f2c4ab1-1234-4abc-9def-0123456789ab"

NETSTAT_SAMPLE = """\
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    192.168.1.10:51000     203.0.113.9:443        ESTABLISHED     1234
  TCP    192.168.1.10:51001     185.220.101.4:6568     ESTABLISHED     1234
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1100
  TCP    [::]:445               [::]:0                 LISTENING       4
  UDP    0.0.0.0:500            *:*                                    2222
  UDP    192.168.1.10:63000     8.8.8.8:53                             3333
"""

TASKLIST_SAMPLE = """\
"AnyDesk.exe","1234","Console","1","50,000 K"
"chrome.exe","5678","Console","1","200,000 K"
"System","4","Services","0","100 K"
"""

NETSH_SHOW_SAMPLE = """\
Rule Name:                            SentinelWall UTM Block In 203.0.113.7
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Domain,Private,Public
Action:                               Block
RemoteIP:                             203.0.113.7/32

Rule Name:                            Windows Defender Firewall Remote Assistance
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Action:                               Allow
"""

DEFENDER_JSON = json.dumps({
    "AMServiceEnabled": True,
    "AntivirusEnabled": True,
    "AntispywareEnabled": True,
    "RealTimeProtectionEnabled": True,
    "BehaviorMonitorEnabled": True,
    "IoavProtectionEnabled": False,
    "NISEnabled": False,
    "AntivirusSignatureVersion": "1.403.1234.0",
    "AntivirusSignatureLastUpdated": "12/29/2026 08:00:00",
    "QuickScanAge": 2,
    "FullScanAge": 30,
})

IPCONFIG_SAMPLE = """\
Windows IP Configuration


Ethernet adapter Ethernet:

   Connection-specific DNS Suffix  . : lan
   IPv4 Address. . . . . . . . . . . : 192.168.1.10
   DNS Servers . . . . . . . . . . . : 127.0.0.1
                                       8.8.8.8
   NetBIOS over Tcpip. . . . . . . . : Enabled

Wireless LAN adapter Wi-Fi:

   DNS Servers . . . . . . . . . . . : 192.168.1.1
"""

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


class Proc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def policies(*rules):
    return PolicySet(device_id="dev-1", rules=list(rules))


# ---------------------------------------------------------------------------
# Platform dispatch
# ---------------------------------------------------------------------------

class TestPlatformDispatch(unittest.TestCase):
    def test_current_mapping(self):
        self.assertEqual(sw_platform.current("windows"), "windows")
        self.assertTrue(sw_platform.is_windows("windows"))
        self.assertTrue(sw_platform.is_macos("macos"))
        self.assertFalse(sw_platform.is_windows("macos"))
        with mock.patch.object(sys, "platform", "win32"):
            self.assertEqual(sw_platform.current(), "windows")
        with mock.patch.object(sys, "platform", "darwin"):
            self.assertEqual(sw_platform.current(), "macos")
        with mock.patch.object(sys, "platform", "linux"):
            self.assertEqual(sw_platform.current(), "linux")

    def test_data_dir_windows_uses_localappdata(self):
        with mock.patch.dict(os.environ,
                             {"LOCALAPPDATA": r"C:\Users\T\AppData\Local"}):
            result = sw_platform.data_dir("windows")
        self.assertEqual(result,
                         Path(r"C:\Users\T\AppData\Local") / "SentinelWall")

    def test_data_dir_other_platforms(self):
        self.assertEqual(sw_platform.data_dir("macos").name, "SentinelWall")
        self.assertIn("Application Support",
                      str(sw_platform.data_dir("macos")))
        self.assertEqual(sw_platform.data_dir("linux"),
                         Path.home() / ".sentinelwall")

    def test_engine_selection(self):
        from sentinelwall.av import ClamAv
        from sentinelwall.pf import PfDriver

        self.assertIsInstance(sw_platform.firewall_driver("windows"),
                              WinFirewallDriver)
        self.assertIsInstance(sw_platform.firewall_driver("macos"),
                              PfDriver)
        self.assertIsInstance(sw_platform.av_engine("windows"), WindowsAv)
        mac_av = sw_platform.av_engine("macos")
        self.assertIsInstance(mac_av, ClamAv)
        self.assertNotIsInstance(mac_av, WindowsAv)
        self.assertIs(sw_platform.permission_watch("windows"),
                      windows_privacy)
        from sentinelwall import tcc

        self.assertIs(sw_platform.permission_watch("macos"), tcc)

    def test_render_and_artifact_per_platform(self):
        ps = policies(PolicyRule("block", "ip", "203.0.113.7"),
                      PolicyRule("block", "domain", "facebook.com"))
        win_rules = sw_platform.render_firewall_rules(ps, "windows")
        self.assertIn("203.0.113.7", win_rules)
        self.assertIn("facebook.com", win_rules)
        mac_rules = sw_platform.render_firewall_rules(ps, "macos")
        self.assertIn("table <sentinelwall_block>", mac_rules)
        preview = sw_platform.render_firewall_preview(ps, "windows")
        self.assertIn("netsh advfirewall", preview)
        self.assertEqual(sw_platform.firewall_artifact_name("windows"),
                         "sentinelwall.netsh.txt")
        self.assertEqual(sw_platform.firewall_artifact_name("macos"),
                         "sentinelwall.anchor")


# ---------------------------------------------------------------------------
# Windows identity + enrollment
# ---------------------------------------------------------------------------

class TestWindowsIdentity(unittest.TestCase):
    def test_read_machine_guid(self):
        seen = {}

        def reader(root, path, value_name):
            seen.update(root=root, path=path, name=value_name)
            return f"  {GUID}  "

        self.assertEqual(windows_identity.read_machine_guid(reader), GUID)
        self.assertEqual(seen["root"], "HKLM")
        self.assertEqual(seen["path"],
                         r"SOFTWARE\Microsoft\Cryptography")
        self.assertEqual(seen["name"], "MachineGuid")

    def test_read_machine_guid_absent_or_broken(self):
        self.assertEqual(
            windows_identity.read_machine_guid(lambda *a: None), "")

        def boom(*a):
            raise RuntimeError("no registry")

        self.assertEqual(windows_identity.read_machine_guid(boom), "")

    def test_enrollment_windows_branch_uses_machine_guid(self):
        fake_std = SimpleNamespace(system=lambda: "Windows",
                                   platform=lambda: "Windows-10-10.0.22621")
        with mock.patch.object(enrollment, "platform", fake_std), \
                mock.patch.object(windows_identity, "read_machine_guid",
                                  lambda: GUID):
            with tempfile.TemporaryDirectory() as tmp:
                identity = enrollment.collect_identity(
                    Path(tmp) / "fallback-device-id")
        self.assertEqual(identity["device_id"], GUID)
        self.assertEqual(identity["os"], "Windows")
        self.assertTrue(identity["mac"])

    def test_masking_applies_identically(self):
        record = {"device_id": GUID, "mac": "a4:83:e7:11:22:2f",
                  "ips": json.dumps(["192.168.1.10"])}
        shown = masking.mask_identity(record)
        self.assertNotIn(GUID, shown["device_id"])
        self.assertIn(GUID[:4], shown["device_id"])
        self.assertIn(GUID[-4:], shown["device_id"])
        self.assertNotIn("a4:83:e7:11:22:2f", shown["mac"])
        self.assertNotIn("192.168.1.10", shown["ips"])


# ---------------------------------------------------------------------------
# netsh generation + driver
# ---------------------------------------------------------------------------

class TestNetshGeneration(unittest.TestCase):
    def test_is_ip_entry(self):
        for entry in ("203.0.113.7", "2001:db8::1", "10.0.0.0/8",
                      "192.168.0.10-192.168.0.20"):
            self.assertTrue(windows_firewall.is_ip_entry(entry), entry)
        for entry in ("facebook.com", "not an ip", ""):
            self.assertFalse(windows_firewall.is_ip_entry(entry), entry)

    def test_add_commands_cover_in_and_out(self):
        cmds = windows_firewall.build_netsh_add_commands(["203.0.113.7"])
        self.assertEqual(len(cmds), 2)
        joined = [" ".join(c) for c in cmds]
        self.assertTrue(any("dir=in" in c for c in joined))
        self.assertTrue(any("dir=out" in c for c in joined))
        for cmd in cmds:
            self.assertEqual(cmd[:5], ["netsh", "advfirewall", "firewall",
                                       "add", "rule"])
            self.assertIn("action=block", cmd)
            self.assertIn("remoteip=203.0.113.7", cmd)
            self.assertTrue(any(p.startswith("name=SentinelWall UTM Block")
                                for p in cmd))

    def test_hostnames_are_skipped_not_faked(self):
        self.assertEqual(
            windows_firewall.build_netsh_add_commands(["facebook.com"]), [])
        self.assertEqual(windows_firewall.skipped_entries(
            ["facebook.com", "203.0.113.7"]), ["facebook.com"])

    def test_delete_precedes_add_for_idempotence(self):
        cmds = windows_firewall.build_netsh_commands(["203.0.113.7"])
        verbs = [c[3] for c in cmds]
        self.assertEqual(verbs, ["delete", "delete", "add", "add"])

    def test_entries_file_round_trip(self):
        text = windows_firewall.render_entries_file(
            {"203.0.113.7", "facebook.com"})
        self.assertEqual(sorted(windows_firewall.parse_entries(text)),
                         ["203.0.113.7", "facebook.com"])

    def test_script_preview_quotes_names_and_explains_hostnames(self):
        script = windows_firewall.render_netsh_script(
            ["203.0.113.7", "facebook.com"])
        self.assertIn('name="SentinelWall UTM Block In 203.0.113.7"',
                      script)
        self.assertIn("facebook.com", script)
        self.assertIn("DNS sinkhole", script)
        self.assertIn("ELEVATED", script)

    def test_parse_netsh_show_filters_to_sentinelwall(self):
        rules = windows_firewall.parse_netsh_show(NETSH_SHOW_SAMPLE)
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["remoteip"], "203.0.113.7/32")
        self.assertEqual(rules[0]["action"], "Block")
        self.assertEqual(windows_firewall.parse_netsh_show(""), [])


class TestWinFirewallDriver(unittest.TestCase):
    def _driver(self, run):
        return WinFirewallDriver(
            run=run, which=lambda name: "netsh", is_windows=True)

    def _artifact(self, tmp, entries=("203.0.113.7",)):
        path = Path(tmp) / "sentinelwall.netsh.txt"
        path.write_text(windows_firewall.render_entries_file(set(entries)))
        return str(path)

    def test_dry_run_never_calls_netsh(self):
        calls = []

        def run(argv, **kw):
            calls.append(argv)
            return Proc(0)

        with tempfile.TemporaryDirectory() as tmp:
            result = self._driver(run).apply(self._artifact(tmp),
                                             apply=False)
        self.assertTrue(result.dry_run)
        self.assertFalse(result.applied)
        self.assertEqual(calls, [])
        self.assertTrue(any("add" in c for c in result.commands))

    def test_apply_runs_deletes_then_adds(self):
        calls = []

        def run(argv, **kw):
            calls.append(argv)
            return Proc(0, "Ok.")

        with tempfile.TemporaryDirectory() as tmp:
            result = self._driver(run).apply(self._artifact(tmp),
                                             apply=True)
        self.assertTrue(result.applied)
        self.assertEqual([c[3] for c in calls],
                         ["delete", "delete", "add", "add"])

    def test_delete_failures_are_tolerated(self):
        def run(argv, **kw):
            return Proc(1 if argv[3] == "delete" else 0)

        with tempfile.TemporaryDirectory() as tmp:
            result = self._driver(run).apply(self._artifact(tmp),
                                             apply=True)
        self.assertTrue(result.applied)

    def test_add_failure_reports_elevation(self):
        def run(argv, **kw):
            return Proc(1 if argv[3] == "add" else 0, "", "Access denied")

        with tempfile.TemporaryDirectory() as tmp:
            result = self._driver(run).apply(self._artifact(tmp),
                                             apply=True)
        self.assertFalse(result.applied)
        self.assertIn("elevated", result.reason)

    def test_unavailable_off_windows(self):
        driver = WinFirewallDriver(run=lambda a, **k: Proc(0),
                                   which=lambda name: None,
                                   is_windows=False)
        self.assertFalse(driver.available())
        self.assertIsNone(driver.current_rules())
        with tempfile.TemporaryDirectory() as tmp:
            result = driver.apply(self._artifact(tmp), apply=True)
        self.assertFalse(result.applied)
        self.assertIn("not available", result.reason)

    def test_current_rules_normalised(self):
        def run(argv, **kw):
            self.assertEqual(argv[1:], ["advfirewall", "firewall", "show",
                                         "rule", "name=all"])
            return Proc(0, NETSH_SHOW_SAMPLE)

        text = self._driver(run).current_rules()
        self.assertIn("SentinelWall UTM Block In 203.0.113.7", text)
        self.assertNotIn("Remote Assistance", text)

    def test_current_rules_empty_when_none_loaded(self):
        driver = self._driver(lambda a, **k: Proc(0, "No rules match."))
        self.assertEqual(driver.current_rules(), "")


# ---------------------------------------------------------------------------
# netstat / tasklist connection monitor
# ---------------------------------------------------------------------------

class TestWindowsConnmon(unittest.TestCase):
    def test_parse_tasklist(self):
        names = windows_connmon.parse_tasklist(TASKLIST_SAMPLE)
        self.assertEqual(names[1234], "AnyDesk.exe")
        self.assertEqual(names[4], "System")

    def test_build_connections_shape(self):
        conns = windows_connmon.build_connections(NETSTAT_SAMPLE,
                                                  TASKLIST_SAMPLE)
        # Listeners and the wildcard UDP row are excluded, like lsof.
        self.assertEqual(len(conns), 3)
        by_remote = {c.remote_ip: c for c in conns}
        anydesk = by_remote["185.220.101.4"]
        self.assertEqual(anydesk.process, "AnyDesk.exe")
        self.assertEqual(anydesk.remote_port, 6568)
        self.assertEqual(anydesk.state, "ESTABLISHED")
        self.assertEqual(anydesk.user, "")  # netstat has no owner column
        dns = by_remote["8.8.8.8"]
        self.assertEqual(dns.process, "pid 3333")  # unknown pid: honest

    def test_snapshot_with_fake_run(self):
        def run(argv):
            if argv[0] == "netstat":
                return NETSTAT_SAMPLE
            if argv[0] == "tasklist":
                return TASKLIST_SAMPLE
            return None

        conns = windows_connmon.snapshot(run=run)
        self.assertEqual(len(conns), 3)
        self.assertEqual(windows_connmon.snapshot(run=lambda a: None), [])

    def test_detections_reuse(self):
        from sentinelwall import connmon
        from sentinelwall.ratguard import match_process

        conns = windows_connmon.build_connections(NETSTAT_SAMPLE,
                                                  TASKLIST_SAMPLE)
        # The agent's relay check calls match_process with the name
        # only, and the >=2-indicator rule means a name alone never
        # convicts — identical on both platforms (the conviction
        # path is the installer watch, which has path evidence).
        # The parity property pinned here: Windows records feed the
        # same function, with the same record shape and result.
        anydesk = [c for c in conns if c.process == "AnyDesk.exe"]
        self.assertEqual(len(anydesk), 2)
        for conn in anydesk:
            self.assertIsNone(match_process(conn.process))
            self.assertEqual(conn.remote, f"{conn.remote_ip}:"
                                          f"{conn.remote_port}")
        scan_lines = []
        for i in range(21):
            scan_lines.append(
                f"  TCP    10.0.0.5:9000     198.51.100.{i}:443"
                f"     SYN_SENT     42")
        scan_conns = windows_connmon.build_connections(
            "\n".join(scan_lines), "")
        self.assertEqual(connmon.detect_port_scan(scan_conns),
                         ["pid 42"])


# ---------------------------------------------------------------------------
# Antivirus: ClamAV paths + Defender status
# ---------------------------------------------------------------------------

class TestWindowsAv(unittest.TestCase):
    def test_parse_defender_status(self):
        parsed = windows_av.parse_defender_status(DEFENDER_JSON)
        self.assertTrue(parsed["antivirus_enabled"])
        self.assertTrue(parsed["realtime_protection_enabled"])
        self.assertFalse(parsed["nis_enabled"])
        self.assertEqual(parsed["signature_version"], "1.403.1234.0")
        self.assertIsNone(windows_av.parse_defender_status("{}"))
        self.assertIsNone(windows_av.parse_defender_status("not json"))

    def test_defender_status_available(self):
        result = windows_av.defender_status(
            run=lambda argv, **kw: Proc(0, DEFENDER_JSON))
        self.assertEqual(result["state"], "available")
        self.assertTrue(result["behavior_monitor_enabled"])

    def test_defender_status_honest_unavailable(self):
        failed = windows_av.defender_status(
            run=lambda argv, **kw: Proc(1, "", "error"))
        self.assertEqual(failed["state"], "unavailable")
        self.assertIn("not assumed", failed["reason"])

        def boom(argv, **kw):
            raise OSError("no powershell")

        missing = windows_av.defender_status(run=boom)
        self.assertEqual(missing["state"], "unavailable")

    def test_clamav_standard_path_detection(self):
        target = str(windows_av.CLAMSCAN_PATHS[0])
        engine = WindowsAv(which=lambda name: None,
                           exists=lambda p: str(p) == target,
                           run=lambda a, **k: Proc(0))
        self.assertTrue(engine.available())
        self.assertEqual(engine.binary, target)

    def test_status_falls_back_to_defender(self):
        engine = WindowsAv(which=lambda name: None,
                           exists=lambda p: False,
                           run=lambda a, **k: Proc(0, DEFENDER_JSON))
        self.assertFalse(engine.available())
        self.assertIn("Defender is the active antivirus", engine.status())

    def test_status_honest_when_nothing_readable(self):
        engine = WindowsAv(which=lambda name: None,
                           exists=lambda p: False,
                           run=lambda a, **k: Proc(1))
        self.assertIn("not installed", engine.status())

    def test_signature_status_from_temp_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            sig_dir = Path(tmp) / "db"
            sig_dir.mkdir()
            (sig_dir / "main.cvd").write_bytes(b"fake")
            engine = WindowsAv(
                which=lambda name: "clamscan" if name == "clamscan"
                else None,
                exists=lambda p: False,
                run=lambda a, **k: Proc(0))
            status = engine.signature_status([sig_dir])
        self.assertEqual(status["state"], "present")
        self.assertTrue(any(f["name"] == "main.cvd"
                            for f in status["files"]))


# ---------------------------------------------------------------------------
# ConsentStore permission watch
# ---------------------------------------------------------------------------

def _reader(records):
    return lambda category: records.get(category)


class TestWindowsPrivacy(unittest.TestCase):
    def test_current_grants_allow_only(self):
        reader = _reader({
            "webcam": {"global": None, "apps": {
                r"C:\Apps\Zoom.exe": "Allow",
                r"C:\Apps\Old.exe": "Deny"}},
            "microphone": {"global": None, "apps": {}},
        })
        grants = windows_privacy.current_grants(reader=reader)
        self.assertEqual(grants["webcam"], {r"C:\Apps\Zoom.exe"})
        self.assertEqual(grants["microphone"], set())

    def test_unreadable_returns_none(self):
        reader = _reader({})  # every category unreadable
        self.assertIsNone(windows_privacy.current_grants(reader=reader))
        self.assertIn("unavailable", windows_privacy.status(reader=reader))

    def test_diff_and_labels(self):
        before = {"webcam": set()}
        after = {"webcam": {r"C:\Apps\AnyDesk.exe"}}
        new = windows_privacy.diff_grants(before, after)
        self.assertEqual(new, [("Camera", r"C:\Apps\AnyDesk.exe")])
        self.assertEqual(windows_privacy.diff_grants(after, after), [])

    def test_status_counts_grants(self):
        reader = _reader({
            "graphicsCapture": {"global": None,
                                "apps": {"app.exe": "Allow"}},
        })
        self.assertIn("1 app(s)", windows_privacy.status(reader=reader))

    def test_watch_contract_constants(self):
        self.assertEqual(windows_privacy.LABEL, "ConsentStore")
        self.assertIn("Settings", windows_privacy.REVOKE_GUIDANCE)
        self.assertIn("webcam", windows_privacy.WATCHED_SERVICES)
        self.assertIn("graphicsCapture", windows_privacy.WATCHED_SERVICES)


# ---------------------------------------------------------------------------
# WireGuard on Windows + VPN manager branch
# ---------------------------------------------------------------------------

class TestWindowsVpn(unittest.TestCase):
    def test_detect_tools_standard_dir(self):
        wg_path = str(windows_vpn.WG_PATHS[0])
        detected = windows_vpn.detect_tools(
            which=lambda name: None,
            exists=lambda p: str(p) == wg_path)
        self.assertEqual(detected["wg"], wg_path)
        self.assertIsNone(detected["wireguard"])
        self.assertIsNone(detected["wg_quick"])  # no wg-quick on Windows
        self.assertTrue(detected["service_model"])
        self.assertTrue(detected["installed"])

    def test_detect_tools_path_first(self):
        detected = windows_vpn.detect_tools(
            which=lambda name: f"/fake/{name}" if name == "wg" else None,
            exists=lambda p: False)
        self.assertEqual(detected["wg"], "/fake/wg")

    def _manager(self, tmp, run):
        config = Config(Path(tmp))
        return VpnManager(
            config,
            which=lambda name: {"wg": "wg",
                                "wireguard": "wireguard"}.get(name),
            run=run, is_windows=True)

    def test_tools_shape_on_windows(self):
        with tempfile.TemporaryDirectory() as tmp:
            mgr = self._manager(tmp, lambda a, **k: Proc(0))
            tools = mgr.tools()
        self.assertIsNone(tools["wg_quick"])
        self.assertTrue(tools["service_model"])
        self.assertEqual(tools["wireguard"], "wireguard")
        self.assertTrue(tools["installed"])

    def test_connect_uses_tunnel_service(self):
        calls = []

        def run(argv, **kw):
            calls.append(argv)
            return Proc(0)

        with tempfile.TemporaryDirectory() as tmp:
            mgr = self._manager(tmp, run)
            mgr.import_config("office", GOOD_CONF)
            result = mgr.connect("office")
        self.assertTrue(result["ok"])
        self.assertEqual(calls[0][1], "/installtunnelservice")
        self.assertTrue(calls[0][2].endswith("office.conf"))

    def test_disconnect_uses_uninstall_service(self):
        calls = []

        def run(argv, **kw):
            calls.append(argv)
            return Proc(0)

        with tempfile.TemporaryDirectory() as tmp:
            mgr = self._manager(tmp, run)
            mgr.import_config("office", GOOD_CONF)
            result = mgr.disconnect("office")
        self.assertTrue(result["ok"])
        self.assertEqual(calls[0][1:], ["/uninstalltunnelservice",
                                        "office"])

    def test_refusal_is_elevation_not_sudo(self):
        def run(argv, **kw):
            return Proc(1, "", "Access is denied")

        with tempfile.TemporaryDirectory() as tmp:
            mgr = self._manager(tmp, run)
            mgr.import_config("office", GOOD_CONF)
            result = mgr.connect("office")
        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_admin"])
        self.assertNotIn("sudo", result["command"])
        self.assertNotIn("sudo", result["reason"])
        self.assertIn("/installtunnelservice", result["command"])

    def test_missing_wireguard_exe_is_honest(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Config(Path(tmp))
            mgr = VpnManager(config, which=lambda name: None,
                             run=lambda a, **k: Proc(0), is_windows=True)
            mgr.import_config("office", GOOD_CONF)
            result = mgr.connect("office")
        self.assertFalse(result["ok"])
        self.assertIn("wireguard.exe is not installed", result["reason"])

    def test_mac_tools_shape_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Config(Path(tmp))
            mgr = VpnManager(
                config,
                which=lambda name: f"/fake/{name}",
                run=lambda a, **k: Proc(0), is_windows=False)
            tools = mgr.tools()
        self.assertEqual(tools["wg_quick"], "/fake/wg-quick")
        self.assertNotIn("wireguard", tools)


# ---------------------------------------------------------------------------
# DNS probe + enforcement panel on Windows
# ---------------------------------------------------------------------------

class TestWindowsDnsEnforcement(unittest.TestCase):
    def test_parse_ipconfig_with_continuations(self):
        self.assertEqual(windows_dns.parse_ipconfig(IPCONFIG_SAMPLE),
                         ["127.0.0.1", "8.8.8.8", "192.168.1.1"])
        self.assertEqual(windows_dns.parse_ipconfig(""), [])

    def test_dns_probe_contract(self):
        servers, source = windows_dns.dns_probe(
            run=lambda argv: IPCONFIG_SAMPLE)
        self.assertEqual(servers[0], "127.0.0.1")
        self.assertEqual(source, "ipconfig /all")
        servers, source = windows_dns.dns_probe(run=lambda argv: None)
        self.assertEqual(servers, [])
        self.assertIn("unavailable", source)

    def test_checklist_windows_wording_same_ids(self):
        from sentinelwall import enforcement

        with tempfile.TemporaryDirectory() as tmp:
            config = Config(Path(tmp))
            ps = policies(PolicyRule("block", "ip", "203.0.113.7"))
            panel = enforcement.build_checklist(
                config, ps, probe=lambda: (["127.0.0.1"], "fixture"),
                platform_name="windows")
        ids = [s["id"] for s in panel["steps"]]
        self.assertEqual(ids, ["rules-generated", "rules-applied",
                               "dns-pointed", "sinkhole-port"])
        self.assertIn("netsh advfirewall", panel["expected_rules"])
        self.assertIn("ELEVATED", panel["steps"][1]["admin_step"])
        self.assertIn("Windows Firewall", panel["steps"][1]["title"])
        self.assertIn("netsh interface ip set dns",
                      panel["steps"][2]["admin_step"])
        self.assertIn("startup entry", panel["steps"][3]["admin_step"])

    def test_firewall_state_windows_driver(self):
        from sentinelwall import enforcement

        applied = WinFirewallDriver(
            run=lambda a, **k: Proc(0, NETSH_SHOW_SAMPLE),
            which=lambda name: "netsh", is_windows=True)
        state = enforcement.firewall_state(applied)
        self.assertEqual(state["state"], "applied")
        self.assertGreaterEqual(state["rule_count"], 1)

        empty = WinFirewallDriver(
            run=lambda a, **k: Proc(0, "No rules match."),
            which=lambda name: "netsh", is_windows=True)
        self.assertEqual(enforcement.firewall_state(empty)["state"],
                         "not applied")

        missing = WinFirewallDriver(run=lambda a, **k: Proc(0),
                                    which=lambda name: None,
                                    is_windows=True)
        state = enforcement.firewall_state(missing)
        self.assertEqual(state["state"], "unknown")
        self.assertIn("netsh", state["detail"])


# ---------------------------------------------------------------------------
# Console with the Windows platform layer selected (subprocess: the
# platform must be faked BEFORE the sentinelwall modules import)
# ---------------------------------------------------------------------------

CONSOLE_WIN_SNIPPET = r"""
import json, os, sys
sys.path.insert(0, os.environ["SW_REPO"])
# Select the Windows platform layer at its own seam: platform
# selection lives in sentinelwall.platform.current(), which the
# console resolves at import time. (Faking sys.platform itself
# would break the stdlib in this Linux interpreter — shutil and
# subprocess import _winapi when sys.platform says win32.)
import sentinelwall.platform as sw_platform
sw_platform.current = lambda name=None: name or "windows"
import console.app as console
assert console.ON_WINDOWS is True, "console must select Windows"
assert console.WATCH.LABEL == "ConsentStore"
assert console.page_signin()  # first-run screen renders pre-sign-in
console.CTX.complete_signin("Test Person", "test@example.com")
dash = console.page_dashboard().decode()
assert "This computer is protected" in dash
assert "ConsentStore" in dash
device = console.CTX.device
assert device["device_id"], "device must be enrolled"
assert device["device_id"] not in dash, "full device ID must stay masked"
assert device["mac"] not in dash, "full MAC must stay masked"
av = console.page_antivirus().decode()
assert "Windows Defender" in av
print("console-windows OK")
"""


class TestConsoleOnWindows(unittest.TestCase):
    def test_console_first_run_and_pages_on_windows(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env["SW_REPO"] = str(ROOT)
            env["LOCALAPPDATA"] = str(Path(tmp) / "LocalAppData")
            env.pop("SENTINELWALL_HOME", None)
            proc = subprocess.run(
                [sys.executable, "-c", CONSOLE_WIN_SNIPPET],
                capture_output=True, text=True, env=env, cwd=str(ROOT),
                timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("console-windows OK", proc.stdout)
            # The Windows data-dir branch was really used.
            data = Path(tmp) / "LocalAppData" / "SentinelWall"
            self.assertTrue((data / "device.json").exists())


# ---------------------------------------------------------------------------
# Windows packaging: launcher, scripts, staging, manifest
# ---------------------------------------------------------------------------

WIN_DIR = ROOT / "app" / "windows"


def _load_winbuild():
    spec = importlib.util.spec_from_file_location(
        "winbuild_wave2", WIN_DIR / "build_windows_app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestWindowsPackaging(unittest.TestCase):
    def test_launcher_cmd_uses_pythonw_and_launcher_script(self):
        cmd = (WIN_DIR / "SentinelWall.cmd").read_text()
        self.assertIn("pythonw", cmd)
        self.assertIn("sentinelwall_launcher", cmd)
        launcher = (WIN_DIR / "sentinelwall_launcher.py").read_text()
        self.assertIn("sentinelwall.launcher", launcher)
        compile(launcher, "sentinelwall_launcher.py", "exec")

    def test_install_script_contract(self):
        text = (WIN_DIR / "install_windows.ps1").read_text()
        for needle in ("LOCALAPPDATA", r"Programs\SentinelWall",
                       "Startup", "DryRun", "Start Menu", "python"):
            self.assertIn(needle, text)

    def test_uninstall_script_keeps_data_by_default(self):
        text = (WIN_DIR / "uninstall_windows.ps1").read_text()
        self.assertIn("PurgeData", text)
        self.assertIn("DryRun", text)
        self.assertIn("Kept your data folder", text)

    def test_staging_includes_windows_entry_points(self):
        module = _load_winbuild()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "SentinelWall"
            self.assertEqual(module.main(["--output", str(out)]), 0)
            for name in ("SentinelWall.cmd", "sentinelwall_launcher.py",
                         "install_windows.ps1", "uninstall_windows.ps1",
                         "AppxManifest.xml"):
                self.assertTrue((out / name).exists(), name)
            version = (out / "VERSION.txt").read_text()
            self.assertIn("Wave 2", version)
            self.assertNotIn("groundwork", version.lower())

    def test_manifest_real_values_only_store_placeholders(self):
        text = (WIN_DIR / "AppxManifest.xml").read_text()
        self.assertIn('Executable="SentinelWall.cmd"', text)
        self.assertIn('Version="0.2.0.0"', text)
        self.assertIn("Tope Badejo", text)
        self.assertIn("__PARTNER_CENTER_PACKAGE_IDENTITY_NAME__", text)
        self.assertIn("__PARTNER_CENTER_PUBLISHER_ID__", text)

    def test_launcher_pid_probe_windows_path_does_not_crash(self):
        from sentinelwall import launcher

        with mock.patch.object(sys, "platform", "win32"):
            # ctypes.windll does not exist on this host: the probe
            # must answer False, never raise.
            self.assertFalse(launcher._pid_alive(999999))
        self.assertTrue(launcher._pid_alive(os.getpid()))


if __name__ == "__main__":
    unittest.main()
