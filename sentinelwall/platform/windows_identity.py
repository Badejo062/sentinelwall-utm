"""Windows device identity — the MachineGuid (Wave 2).

The Windows device ID is the machine's MachineGuid, stored by Windows
itself at HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid. It is
stable across reboots and reinstalls of SentinelWall, unique per
Windows installation, and is the identity the enrollment contract
(IP + MAC + device ID) attaches policies to — the exact counterpart
of the macOS IOPlatformUUID.

The registry read goes through an injectable `read_value` callable so
the logic is testable on any platform with a fake registry. The
default reader imports winreg lazily, inside the function, so this
module imports cleanly on macOS and Linux; there it simply reports
"no value" and enrollment falls back to its persisted UUID.
"""

from __future__ import annotations

MACHINE_GUID_ROOT = "HKLM"
MACHINE_GUID_PATH = r"SOFTWARE\Microsoft\Cryptography"
MACHINE_GUID_VALUE = "MachineGuid"


def _winreg_read_value(root: str, path: str, value_name: str):
    """Default registry reader backed by winreg (Windows only).

    Returns the value as a string, or None when winreg is unavailable
    (non-Windows), the key is absent, or the value is missing."""
    try:
        import winreg
    except ImportError:
        return None
    hives = {
        "HKLM": winreg.HKEY_LOCAL_MACHINE,
        "HKCU": winreg.HKEY_CURRENT_USER,
    }
    hive = hives.get(root)
    if hive is None:
        return None
    try:
        key = winreg.OpenKey(hive, path)
        value, _ = winreg.QueryValueEx(key, value_name)
        winreg.CloseKey(key)
    except OSError:
        return None
    return str(value) if value is not None else None


def read_machine_guid(read_value=None) -> str:
    """Return this machine's MachineGuid, or "" when it cannot be
    read (non-Windows, or the value is absent). Never raises."""
    reader = read_value or _winreg_read_value
    try:
        value = reader(MACHINE_GUID_ROOT, MACHINE_GUID_PATH,
                       MACHINE_GUID_VALUE)
    except Exception:
        return ""
    return (value or "").strip()
