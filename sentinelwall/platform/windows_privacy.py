"""Windows permission watch — the CapabilityAccessManager
ConsentStore (Wave 2), the counterpart of the macOS TCC watch.

Windows records per-app consent for sensitive capabilities in the
current user's registry, under
HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\
CapabilityAccessManager\\ConsentStore\\<category> — one key per
category (webcam, microphone, location, graphicsCapture, …), a
"Value" of Allow/Deny on the key itself and on each app subkey
(packaged apps by their package family name; desktop apps under a
"NonPackaged" subkey, their paths encoded with '#' in place of '\\').

A remote-access scam needs the victim's screen and microphone. A NEW
app appearing in these records with Allow is therefore the same
class of signal as a new TCC grant, and this watch diffs the records
the same way.

Honest limits, stated wherever the status is shown:
- This watch is READ-ONLY and CURRENT-USER only: it sees the
  signed-in user's ConsentStore, not other users' and not the
  machine-wide (HKLM) policy store.
- The ConsentStore covers the capabilities Windows routes through
  it. It is NOT a complete record of screen access: a desktop app
  the user already runs with their own rights can capture the
  screen through paths that never touch the ConsentStore. Absence
  of a record means "no consent record", never "no access".
- Whether the graphicsCapture category exists at all depends on
  the Windows version; when it is absent the watch simply has no
  screen-capture category to report.

The registry read goes through an injectable `reader` callable so
the diffing logic is testable on any platform with fixtures. The
default reader imports winreg lazily; off Windows it reports the
watch unavailable instead of pretending to watch.
"""

from __future__ import annotations

LABEL = "ConsentStore"
UNAVAILABLE_REASON = ("the ConsentStore could not be read in this "
                      "Windows session")
REVOKE_GUIDANCE = ("If you did not just approve this in Settings, "
                   "revoke it in Settings → Privacy & security → "
                   "App permissions.")
GRANT_CONTEXT = ("Remote-access scams ask for exactly these "
                 "permissions — camera, microphone, and screen "
                 "capture — so a grant you do not recognise is "
                 "treated as hostile until you say otherwise.")

BASE_PATH = (r"SOFTWARE\Microsoft\Windows\CurrentVersion"
             r"\CapabilityAccessManager\ConsentStore")

# ConsentStore category -> console label (same shape as tcc's
# WATCHED_SERVICES).
WATCHED_SERVICES = {
    "webcam": "Camera",
    "microphone": "Microphone",
    "location": "Location",
    "graphicsCapture": "Screen capture",
}


def _winreg_reader(category: str) -> dict | None:
    """Default reader: one ConsentStore category from the real
    registry. Returns {"global": str|None, "apps": {name: value}},
    an empty record when the category key does not exist, or None
    when the registry itself cannot be read here."""
    try:
        import winreg
    except ImportError:
        return None
    path = BASE_PATH + "\\" + category
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, path)
    except FileNotFoundError:
        return {"global": None, "apps": {}}
    except OSError:
        return None
    record: dict = {"global": None, "apps": {}}
    try:
        try:
            value, _ = winreg.QueryValueEx(key, "Value")
            record["global"] = str(value)
        except OSError:
            pass
        index = 0
        while True:
            try:
                sub = winreg.EnumKey(key, index)
            except OSError:
                break
            index += 1
            _read_app(key, sub, record)
    finally:
        winreg.CloseKey(key)
    return record


def _read_app(parent_key, subkey_name: str, record: dict) -> None:
    """Read one app subkey's Value into the record. The NonPackaged
    subkey holds desktop apps one level deeper, with '#' standing
    in for '\\' in their paths; names are un-escaped for display."""
    import winreg

    try:
        sub = winreg.OpenKey(parent_key, subkey_name)
    except OSError:
        return
    try:
        if subkey_name.lower() == "nonpackaged":
            index = 0
            while True:
                try:
                    leaf = winreg.EnumKey(sub, index)
                except OSError:
                    break
                index += 1
                _read_app(sub, leaf, record)
            return
        try:
            value, _ = winreg.QueryValueEx(sub, "Value")
        except OSError:
            return
        record["apps"][subkey_name.replace("#", "\\")] = str(value)
    finally:
        winreg.CloseKey(sub)


def current_grants(reader=None) -> dict[str, set[str]] | None:
    """Return {category: {app, ...}} for apps recorded as Allow,
    or None when the registry cannot be read at all (non-Windows,
    or winreg unavailable). A category that simply has no key yet
    contributes an empty set, not a failure."""
    reader = reader or _winreg_reader
    grants: dict[str, set[str]] = {}
    readable = False
    for category in WATCHED_SERVICES:
        record = reader(category)
        if record is None:
            continue
        readable = True
        allowed = {app for app, value in record.get("apps", {}).items()
                   if str(value).lower() == "allow"}
        grants[category] = allowed
    return grants if readable else None


def diff_grants(before: dict[str, set[str]],
                after: dict[str, set[str]]) -> list[tuple[str, str]]:
    """New grants appearing in `after`: [(service_label, app), ...]
    — the same contract as the TCC watch's diff."""
    new: list[tuple[str, str]] = []
    for category, apps in after.items():
        for app in apps - before.get(category, set()):
            new.append((WATCHED_SERVICES.get(category, category), app))
    return sorted(new)


def status(reader=None) -> str:
    grants = current_grants(reader)
    if grants is None:
        return ("unavailable — the ConsentStore can only be read on "
                "Windows, by the signed-in user's own agent")
    total = sum(len(v) for v in grants.values())
    return (f"watching — {total} app(s) hold camera, microphone, "
            "location, or screen-capture permission on record")
