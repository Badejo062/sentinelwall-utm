"""Tests for the DEC-05 packaging wave: first-run sign-in/enrollment
state, the app launcher's idempotence logic, the bundle template,
the build/install/uninstall scripts (dry-run and temp-dir installs),
and the Windows packaging groundwork stub."""

import importlib.util
import json
import os
import plistlib
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall import firstrun, launcher  # noqa: E402
from sentinelwall.config import Config  # noqa: E402
from sentinelwall.store import Store  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
BASH = shutil.which("bash")


class TestFirstrun(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.config = Config(self.tmp)
        self.store = Store(self.config.db_path)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_entry_state_starts_at_signin(self):
        self.assertEqual(firstrun.entry_state(self.config), "signin")
        self.assertIsNone(firstrun.load_owner(self.config))

    def test_save_owner_enrolls_and_flips_state(self):
        record = firstrun.save_owner(self.config, self.store,
                                     "Test Person", "test@example.com")
        self.assertEqual(firstrun.entry_state(self.config), "dashboard")
        owner = firstrun.load_owner(self.config)
        self.assertEqual(owner["name"], "Test Person")
        self.assertEqual(owner["email"], "test@example.com")
        self.assertEqual(owner["device_id"], record["device_id"])
        # Identity was auto-captured by enrollment, not typed.
        self.assertTrue(record["mac"])
        self.assertTrue(record["device_id"])
        self.assertTrue(record["token"])
        self.assertTrue(self.config.device_path.exists())
        actions = [row["action"] for row in self.store.audit_log()]
        self.assertIn("owner_signed_in", actions)

    def test_validation_rejects_bad_input(self):
        for name, email in [("", "a@b.com"), ("  ", "a@b.com"),
                            ("X", "no-at-sign"), ("X", "a@@b.com"),
                            ("X", "a@nodot"), ("X", "@b.com")]:
            with self.assertRaises(ValueError):
                firstrun.save_owner(self.config, self.store, name, email)
        self.assertEqual(firstrun.entry_state(self.config), "signin")

    def test_corrupt_owner_file_means_signin(self):
        firstrun.owner_path(self.config).write_text("{not json")
        self.assertIsNone(firstrun.load_owner(self.config))
        self.assertEqual(firstrun.entry_state(self.config), "signin")


class TestLauncher(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.config = Config(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_console_probe_against_real_socket(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            self.assertTrue(launcher.console_running(port))
        finally:
            srv.close()
        self.assertFalse(launcher.console_running(port))

    def test_agent_probe_reads_pidfile(self):
        self.assertFalse(launcher.agent_running(self.config))
        launcher.agent_pid_path(self.config).write_text(str(os.getpid()))
        self.assertTrue(launcher.agent_running(self.config))
        launcher.agent_pid_path(self.config).write_text("999999999")
        self.assertFalse(launcher.agent_running(self.config))
        launcher.agent_pid_path(self.config).write_text("garbage")
        self.assertFalse(launcher.agent_running(self.config))

    def test_ensure_services_is_idempotent(self):
        state = {"agent": False, "console": False}
        spawned = []

        def fake_spawn(cmd, root, log_path):
            spawned.append(cmd)
            if "sentinelwall.agent" in " ".join(cmd):
                state["agent"] = True
            else:
                state["console"] = True

        kwargs = dict(
            spawn=fake_spawn, root=ROOT,
            agent_probe=lambda cfg: state["agent"],
            console_probe=lambda port: state["console"])
        first = launcher.ensure_services(self.config, **kwargs)
        self.assertEqual(first, ["started-agent", "started-console"])
        second = launcher.ensure_services(self.config, **kwargs)
        self.assertEqual(second, ["agent-already-running",
                                  "console-already-running"])
        self.assertEqual(len(spawned), 2)  # nothing new was spawned


CONSOLE_SNIPPET = r"""
import json, os, sys
sys.path.insert(0, os.environ["SW_REPO"])
import console.app as console
assert console.CTX.setup_complete is False, "fresh home must need sign-in"
signin = console.page_signin().decode()
assert 'name="name"' in signin and 'name="email"' in signin
assert "/welcome" in signin
console.CTX.complete_signin("Test Person", "test@example.com")
assert console.CTX.setup_complete is True
dash = console.page_dashboard().decode()
assert "This computer is protected" in dash
assert "Test Person" in dash and "test@example.com" in dash
assert console.CTX.device["mac"] and console.CTX.device["device_id"]
print("console-first-run OK")
"""


class TestConsoleFirstRun(unittest.TestCase):
    def test_signin_then_dashboard_in_fresh_home(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env["SENTINELWALL_HOME"] = str(Path(tmp) / "data")
            env["SW_REPO"] = str(ROOT)
            proc = subprocess.run(
                [sys.executable, "-c", CONSOLE_SNIPPET],
                capture_output=True, text=True, env=env, cwd=str(ROOT))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("console-first-run OK", proc.stdout)


@unittest.skipUnless(BASH, "bash not available")
class TestScripts(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_script(self, args, env_extra=None):
        env = dict(os.environ)
        if env_extra:
            env.update(env_extra)
        return subprocess.run([BASH] + [str(a) for a in args],
                              capture_output=True, text=True, env=env,
                              cwd=str(ROOT))

    def test_bundle_template_plist(self):
        with open(ROOT / "app/template/Contents/Info.plist", "rb") as fh:
            plist = plistlib.load(fh)
        self.assertEqual(plist["CFBundleName"], "SentinelWall UTM")
        self.assertEqual(plist["CFBundleIdentifier"],
                         "com.topebadejo.sentinelwall")
        self.assertEqual(plist["CFBundleExecutable"], "SentinelWall")
        self.assertEqual(plist["CFBundleShortVersionString"], "0.3.0")

    def test_build_dry_run_writes_nothing(self):
        out = self.tmp / "SentinelWall.app"
        proc = self.run_script([ROOT / "app/build_app.sh",
                                "--dry-run", "--output", out])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("[dry-run]", proc.stdout)
        self.assertFalse(out.exists())

    def test_build_real_bundle_layout(self):
        out = self.tmp / "SentinelWall.app"
        proc = self.run_script([ROOT / "app/build_app.sh",
                                "--output", out])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue((out / "Contents/Resources/sentinelwall/agent.py").exists())
        self.assertTrue((out / "Contents/Resources/console/app.py").exists())
        self.assertFalse(list(out.rglob("__pycache__")))
        exe = out / "Contents/MacOS/SentinelWall"
        self.assertTrue(exe.exists())
        self.assertTrue(os.access(exe, os.X_OK))
        with open(out / "Contents/Info.plist", "rb") as fh:
            plist = plistlib.load(fh)
        self.assertEqual(plist["CFBundleIdentifier"],
                         "com.topebadejo.sentinelwall")

    def _install_env(self):
        return {
            "SW_APP_DIR": str(self.tmp / "Applications"),
            "SW_LAUNCHAGENTS_DIR": str(self.tmp / "LaunchAgents"),
            "SW_LOG_DIR": str(self.tmp / "Logs"),
        }

    def test_install_dry_run_writes_nothing(self):
        proc = self.run_script([ROOT / "app/install.sh", "--dry-run"],
                               self._install_env())
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse((self.tmp / "Applications").exists())
        self.assertFalse((self.tmp / "LaunchAgents").exists())

    def test_install_then_uninstall_in_temp_dirs(self):
        env = self._install_env()
        # A pre-built bundle in the repo app dir is what install copies;
        # build one into place if absent, in a scratch output instead:
        # install.sh builds it itself when missing, which is the path
        # under test here.
        proc = self.run_script([ROOT / "app/install.sh"], env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        app_dest = self.tmp / "Applications/SentinelWall.app"
        plist_dest = (self.tmp / "LaunchAgents"
                      / "com.topebadejo.sentinelwall.plist")
        self.assertTrue((app_dest / "Contents/Info.plist").exists())
        self.assertTrue(plist_dest.exists())
        rendered = plist_dest.read_text()
        self.assertNotIn("__PYTHON__", rendered)
        self.assertNotIn("__RESOURCES__", rendered)
        with open(plist_dest, "rb") as fh:
            agent = plistlib.load(fh)
        self.assertEqual(agent["Label"], "com.topebadejo.sentinelwall")
        self.assertTrue(agent["RunAtLoad"])

        proc = self.run_script([ROOT / "app/uninstall.sh"], env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(app_dest.exists())
        self.assertFalse(plist_dest.exists())


class TestWindowsStub(unittest.TestCase):
    def _load(self):
        path = ROOT / "app/windows/build_windows_app.py"
        spec = importlib.util.spec_from_file_location("winbuild", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_dry_run_writes_nothing(self):
        module = self._load()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "SentinelWall"
            rc = module.main(["--dry-run", "--output", str(out)])
            self.assertEqual(rc, 0)
            self.assertFalse(out.exists())

    def test_staging_layout(self):
        module = self._load()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "SentinelWall"
            rc = module.main(["--output", str(out)])
            self.assertEqual(rc, 0)
            self.assertTrue((out / "sentinelwall/agent.py").exists())
            self.assertTrue((out / "console/app.py").exists())
            self.assertTrue((out / "SentinelWall.cmd").exists())
            # Wave 2: the staged build is the real Windows
            # application, not the Stage-6 groundwork stub.
            version_txt = (out / "VERSION.txt").read_text()
            self.assertIn("Wave 2", version_txt)
            self.assertNotIn("groundwork", version_txt.lower())
            self.assertFalse(list(out.rglob("__pycache__")))


if __name__ == "__main__":
    unittest.main()
