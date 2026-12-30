"""TCC permission watch — who can see/control this Mac?

macOS TCC databases record which apps hold sensitive grants:
Screen Recording (kTCCServiceScreenCapture), Accessibility
(kTCCServiceAccessibility), and Full Disk Access
(kTCCServiceSystemPolicyAllFiles). A screen-share scam only works once
one of these grants exists — so a NEW grant to an app is a
highest-value alert (build plan §3.2, layer 4).

Honesty constraints:
- Reading TCC.db is itself TCC-protected: the agent needs the owner's
  Full Disk Access grant. Without it, reads fail and this module
  reports "unavailable — grant needed" instead of pretending to watch.
- TCC is read-only truth. We can see grants and alert on changes; we
  cannot revoke another app's grant. Revocation is the owner's click
  in System Settings → Privacy & Security, and alerts link him there.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

WATCHED_SERVICES = {
    "kTCCServiceScreenCapture": "Screen Recording",
    "kTCCServiceAccessibility": "Accessibility",
    "kTCCServiceSystemPolicyAllFiles": "Full Disk Access",
}

USER_TCC = Path.home() / "Library" / "Application Support" / "com.apple.TCC" / "TCC.db"
SYSTEM_TCC = Path("/Library/Application Support/com.apple.TCC/TCC.db")

# Permission-watch contract (shared with the Windows ConsentStore
# watch via sentinelwall.platform): callers use these instead of
# hard-coding macOS wording.
LABEL = "TCC"
UNAVAILABLE_REASON = "Full Disk Access grant needed"
REVOKE_GUIDANCE = ("If you did not just approve this in System "
                   "Settings, revoke it in System Settings → "
                   "Privacy & Security.")
GRANT_CONTEXT = "Screen-share scams only work after this grant exists."


def read_grants(db_path: Path) -> dict[str, set[str]] | None:
    """Return {service: {client, ...}} for granted rows, or None when
    the database cannot be read (missing or permission denied)."""
    if not Path(db_path).exists():
        return None
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        rows = conn.execute(
            "SELECT service, client FROM access WHERE auth_value = 2"
        ).fetchall()
        conn.close()
    except sqlite3.Error:
        return None
    grants: dict[str, set[str]] = {}
    for service, client in rows:
        if service in WATCHED_SERVICES:
            grants.setdefault(service, set()).add(client)
    return grants


def current_grants() -> dict[str, set[str]] | None:
    """Merged user + system grants; None if neither DB is readable."""
    merged: dict[str, set[str]] = {}
    readable = False
    for path in (USER_TCC, SYSTEM_TCC):
        grants = read_grants(path)
        if grants is not None:
            readable = True
            for service, clients in grants.items():
                merged.setdefault(service, set()).update(clients)
    return merged if readable else None


def diff_grants(before: dict[str, set[str]],
                after: dict[str, set[str]]) -> list[tuple[str, str]]:
    """New grants appearing in `after`: [(service_label, client), ...]"""
    new: list[tuple[str, str]] = []
    for service, clients in after.items():
        for client in clients - before.get(service, set()):
            new.append((WATCHED_SERVICES.get(service, service), client))
    return sorted(new)


def status() -> str:
    grants = current_grants()
    if grants is None:
        return ("unavailable — the agent needs the owner's Full Disk "
                "Access grant to read the TCC database")
    total = sum(len(v) for v in grants.values())
    return f"watching — {total} sensitive grant(s) on record"
