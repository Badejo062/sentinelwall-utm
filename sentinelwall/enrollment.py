"""Device enrollment — captures exactly what the owner specified:
IP address(es) + MAC address + device ID, plus hostname / OS / version.

Identity model (build plan §2): MAC + device ID are the stable identity,
IP is state (it changes). Policies attach to the device ID. The console
issues a per-device token; every agent event carries it.
"""

from __future__ import annotations

import json
import platform
import secrets
import socket
import subprocess
import time
import uuid
from pathlib import Path

from . import __version__


def _mac_address() -> str:
    """MAC of the primary interface via uuid.getnode(), formatted."""
    node = uuid.getnode()
    return ":".join(f"{(node >> (8 * (5 - i))) & 0xFF:02x}" for i in range(6))


def _ip_addresses() -> list[str]:
    ips: set[str] = set()
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    # Outbound-facing address (no traffic is sent; UDP connect picks a route)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("1.1.1.1", 80))
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    return sorted(ips)


def _device_id() -> str:
    """Stable hardware identity.
    macOS: IOPlatformUUID via ioreg. Windows: MachineGuid from the
    registry (sentinelwall.platform.windows_identity — the same key
    and value this module always read, now behind an injectable
    reader so it is testable off Windows).
    Fallback: persisted random UUID (dev/CI machines without the above).
    """
    system = platform.system()
    if system == "Darwin":
        try:
            out = subprocess.run(
                ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
                capture_output=True, text=True, timeout=5,
            ).stdout
            for line in out.splitlines():
                if "IOPlatformUUID" in line:
                    return line.split('"')[-2]
        except (OSError, subprocess.SubprocessError):
            pass
    if system == "Windows":
        from .platform import windows_identity

        guid = windows_identity.read_machine_guid()
        if guid:
            return guid
    # Linux / fallback: /etc/machine-id when present
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            text = Path(p).read_text().strip()
            if text:
                return text
        except OSError:
            continue
    return ""


def collect_identity(fallback_id_path: Path) -> dict:
    device_id = _device_id()
    if not device_id:
        # Persist a generated ID so re-enrollment is stable on dev machines.
        if fallback_id_path.exists():
            device_id = fallback_id_path.read_text().strip()
        else:
            device_id = str(uuid.uuid4())
            fallback_id_path.parent.mkdir(parents=True, exist_ok=True)
            fallback_id_path.write_text(device_id)
    return {
        "device_id": device_id,
        "hostname": socket.gethostname(),
        "os": platform.system(),
        "os_version": platform.platform(),
        "mac": _mac_address(),
        "ips": json.dumps(_ip_addresses()),
        "agent_version": __version__,
    }


def enroll(config, store) -> dict:
    """Enroll (or refresh) this device and persist the record locally."""
    identity = collect_identity(config.data_dir / "fallback-device-id")
    now = time.time()
    existing = {}
    if config.device_path.exists():
        try:
            parsed = json.loads(config.device_path.read_text())
            if isinstance(parsed, dict):
                existing = parsed
        except (OSError, json.JSONDecodeError):
            # A corrupt device.json used to crash enrollment —
            # and with it every agent run. Treat it as a fresh
            # enrollment instead; identity is re-collected from
            # the machine below anyway (DEC-09 hardening).
            existing = {}
    token = existing.get("token") or secrets.token_hex(24)
    enrolled_at = existing.get("enrolled_at", now)
    record = {**identity, "token": token, "enrolled_at": enrolled_at,
              "last_seen": now}
    store.upsert_device(record)
    config.device_path.write_text(json.dumps(record, indent=2))
    store.audit("agent", "device_enrolled",
                {"device_id": identity["device_id"],
                 "hostname": identity["hostname"]})
    return record
