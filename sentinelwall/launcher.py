"""App launcher — the entry point inside SentinelWall.app (DEC-05).

Opening the application does three things, idempotently:

    1. start the agent services if they are not already running,
    2. start the local console if it is not already running,
    3. open the console as the app's window.

The console window is the local console URL opened in the default
browser. That is the honest standard-library route: a native embedded
webview needs PyObjC/WebKit bindings, which are not standard library,
so Wave 1 packaging does not pretend to ship one. The console itself
is unchanged — same pages, same data, served on 127.0.0.1 only.

Running the launcher twice is safe: running services are detected
(pid file for the agent, a localhost socket probe for the console)
and left alone.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

from .config import Config

CONSOLE_HOST = "127.0.0.1"
CONSOLE_PORT = int(os.environ.get("SENTINELWALL_CONSOLE_PORT", "8787"))


def app_root() -> Path:
    """Where sentinelwall/ and console/ live: the repo root in
    development, Contents/Resources inside the built .app."""
    env = os.environ.get("SENTINELWALL_APP_ROOT")
    if env:
        return Path(env).expanduser()
    return Path(__file__).resolve().parent.parent


def console_script(root: Path | None = None) -> Path:
    return (root or app_root()) / "console" / "app.py"


def console_url(port: int = CONSOLE_PORT) -> str:
    return f"http://{CONSOLE_HOST}:{port}/"


def console_running(port: int = CONSOLE_PORT, host: str = CONSOLE_HOST,
                    timeout: float = 0.35) -> bool:
    """True if something accepts a TCP connection on the console port."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def agent_pid_path(config: Config) -> Path:
    return config.data_dir / "agent.pid"


def _pid_alive(pid: int) -> bool:
    """Existence probe for a pid. POSIX: os.kill(pid, 0). Windows:
    OpenProcess via ctypes (stdlib) — os.kill's signal semantics
    differ there, so the launcher never relies on them. Any failure
    to even ask is reported as "not alive" rather than guessed."""
    if sys.platform.startswith("win"):
        try:
            import ctypes

            process_query_limited_information = 0x1000
            handle = ctypes.windll.kernel32.OpenProcess(
                process_query_limited_information, False, pid)
            if not handle:
                return False
            ctypes.windll.kernel32.CloseHandle(handle)
            return True
        except Exception:
            return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def agent_running(config: Config) -> bool:
    """True if the pid file names a live process."""
    try:
        pid = int(agent_pid_path(config).read_text().strip())
    except (OSError, ValueError):
        return False
    if pid <= 0:
        return False
    return _pid_alive(pid)


def _default_spawn(cmd: list[str], root: Path, log_path: Path) -> None:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(root) + os.pathsep + env.get("PYTHONPATH", "")
    env["SENTINELWALL_APP_ROOT"] = str(root)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log = open(log_path, "ab")
    subprocess.Popen(cmd, stdout=log, stderr=log, env=env,
                     start_new_session=True)


def ensure_services(config: Config, port: int = CONSOLE_PORT,
                    spawn=None, root: Path | None = None,
                    console_probe=console_running,
                    agent_probe=agent_running) -> list[str]:
    """Start whatever is not running; return the actions taken.

    Idempotent: a second call with everything running starts nothing
    and reports "already-running" for both services. `spawn` is
    injectable for tests; the default spawns detached child processes
    with output appended to the data directory's log folder.
    """
    root = root or app_root()
    spawn = spawn or _default_spawn
    actions: list[str] = []
    if agent_probe(config):
        actions.append("agent-already-running")
    else:
        spawn([sys.executable, "-m", "sentinelwall.agent", "run"],
              root, config.logs_dir / "agent-launch.log")
        actions.append("started-agent")
    if console_probe(port):
        actions.append("console-already-running")
    else:
        spawn([sys.executable, str(console_script(root)),
               "--port", str(port)],
              root, config.logs_dir / "console-launch.log")
        actions.append("started-console")
    return actions


def wait_for_console(port: int = CONSOLE_PORT, attempts: int = 40,
                     delay: float = 0.25) -> bool:
    for _ in range(attempts):
        if console_running(port):
            return True
        time.sleep(delay)
    return False


def main(argv: list[str] | None = None) -> int:
    config = Config()
    actions = ensure_services(config)
    for action in actions:
        print(f"SentinelWall launcher: {action}")
    if wait_for_console():
        webbrowser.open(console_url())
        print(f"SentinelWall UTM console: {console_url()}")
    else:
        print("SentinelWall console did not come up; see logs in "
              f"{config.logs_dir}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
