"""Configuration and filesystem layout for the SentinelWall UTM agent.

Everything the agent writes lives under one data directory so the install
on a real machine is easy to audit and easy to remove:

    <data_dir>/
        sentinelwall.db     SQLite store (devices, events, alerts, audit)
        device.json         this device's enrollment record + token
        vault/              quarantine vault (files stored by hash name)
        feeds/              downloaded threat-intel lists + status
        policies.json       per-device policy rules
        logs/               agent log files

Default data dir: ~/Library/Application Support/SentinelWall on macOS,
~/.sentinelwall elsewhere. Override with SENTINELWALL_HOME.
"""

from __future__ import annotations

import os
import platform
from pathlib import Path


def default_data_dir() -> Path:
    env = os.environ.get("SENTINELWALL_HOME")
    if env:
        return Path(env).expanduser()
    if platform.system() == "Darwin":
        return Path.home() / "Library" / "Application Support" / "SentinelWall"
    return Path.home() / ".sentinelwall"


class Config:
    def __init__(self, data_dir: Path | None = None):
        self.data_dir = Path(data_dir) if data_dir else default_data_dir()
        self.db_path = self.data_dir / "sentinelwall.db"
        self.device_path = self.data_dir / "device.json"
        self.vault_dir = self.data_dir / "vault"
        self.feeds_dir = self.data_dir / "feeds"
        self.policies_path = self.data_dir / "policies.json"
        self.logs_dir = self.data_dir / "logs"
        # DNS sinkhole: port 53 needs admin on the real install; 53535 is
        # the unprivileged default used for development/testing.
        self.dns_port = int(os.environ.get("SENTINELWALL_DNS_PORT", "53535"))
        self.dns_upstream = os.environ.get("SENTINELWALL_DNS_UPSTREAM", "1.1.1.1")
        # Folders watched for on-arrival file scanning.
        home = Path.home()
        self.watch_folders = [
            home / "Downloads",
            home / "Desktop",
            home / "Documents",
        ]
        self.ensure_dirs()

    def ensure_dirs(self) -> None:
        for d in (self.data_dir, self.vault_dir, self.feeds_dir, self.logs_dir):
            d.mkdir(parents=True, exist_ok=True)
