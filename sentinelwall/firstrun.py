"""First-run owner sign-in and enrollment state (DEC-05 packaging).

The packaged application opens on a sign-in screen the first time it
runs: the owner enters their name and email once, and the app enrolls
the computer automatically — MAC address + device ID + IP address,
captured by sentinelwall.enrollment, never typed by hand. On every
later launch the owner goes straight to the dashboard.

Everything is local. Wave 1 has no account server: the owner profile
is a JSON file in the data directory, next to the device record. The
profile answers "whose computer is this?" for the console; the device
record and its token remain the machine's identity.

State decision (entry_state):
    owner profile present  -> "dashboard"
    owner profile absent   -> "signin"
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from .enrollment import enroll

OWNER_FILENAME = "owner.json"


def owner_path(config) -> Path:
    return config.data_dir / OWNER_FILENAME


def load_owner(config) -> dict | None:
    """Return the saved owner profile, or None if sign-in has not run."""
    path = owner_path(config)
    if not path.exists():
        return None
    try:
        profile = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    if not profile.get("name") or not profile.get("email"):
        return None
    return profile


def entry_state(config) -> str:
    """Which screen the app entry shows: "signin" or "dashboard"."""
    return "dashboard" if load_owner(config) is not None else "signin"


def validate_owner(name: str, email: str) -> tuple[str, str]:
    """Trim and validate the two sign-in fields. Raises ValueError with
    a plain-language message the console can show as-is."""
    name = (name or "").strip()
    email = (email or "").strip()
    if not name:
        raise ValueError("Enter your name.")
    if email.count("@") != 1:
        raise ValueError("Enter an email address with one @ sign.")
    local, _, domain = email.partition("@")
    if not local or "." not in domain or domain.startswith(".") \
            or domain.endswith("."):
        raise ValueError("Enter a complete email address, "
                         "for example name@example.com.")
    return name, email


def save_owner(config, store, name: str, email: str) -> dict:
    """Persist the owner profile and enroll this computer.

    Enrollment auto-captures MAC address + device ID + IP addresses via
    sentinelwall.enrollment.enroll; the owner types none of it. Returns
    the device record. Audited like every other identity event.
    """
    name, email = validate_owner(name, email)
    record = enroll(config, store)
    profile = {
        "name": name,
        "email": email,
        "device_id": record["device_id"],
        "signed_in_at": time.time(),
    }
    owner_path(config).write_text(json.dumps(profile, indent=2))
    store.audit("owner", "owner_signed_in",
                {"device_id": record["device_id"]})
    return record
