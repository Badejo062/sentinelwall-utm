"""Feed API keys — stored locally, owner-only, never logged.

Stage 2 (activation): abuse.ch moved its exports (URLhaus CSV,
MalwareBazaar hash sets) behind a free Auth-Key in June 2025. The
owner pastes the key into the console Settings page; it is stored
ONLY in the app's local data directory in a file with 0600
permissions. The key is never written to the repository, never put
in the audit log, never shown back in the console (the Settings page
shows only "saved" / "not saved"), and is sent only as the
`Auth-Key` header to abuse.ch endpoints.

PhishTank note: the feed loaders in sentinelwall/feeds.py do not
include a PhishTank loader, so no PhishTank key field exists —
adding a key store for a feed that does not exist would be theatre.
If a PhishTank loader is added later, its key belongs here too.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

KEYS_FILENAME = "feed-keys.json"
KNOWN_KEYS = ("abusech",)


class FeedKeys:
    def __init__(self, config):
        self.path = Path(config.data_dir) / KEYS_FILENAME

    def _read(self) -> dict:
        if self.path.exists():
            try:
                return json.loads(self.path.read_text())
            except (OSError, json.JSONDecodeError):
                return {}
        return {}

    def get(self, name: str) -> str | None:
        value = self._read().get(name)
        return value if isinstance(value, str) and value else None

    def save(self, name: str, value: str) -> None:
        if name not in KNOWN_KEYS:
            raise ValueError(f"unknown feed key: {name}")
        value = (value or "").strip()
        if not value:
            raise ValueError("The key is empty — paste the Auth-Key "
                             "from your abuse.ch account.")
        data = self._read()
        data[name] = value
        self.path.write_text(json.dumps(data, indent=2))
        os.chmod(self.path, 0o600)

    def clear(self, name: str) -> bool:
        data = self._read()
        existed = name in data
        data.pop(name, None)
        if existed:
            self.path.write_text(json.dumps(data, indent=2))
            os.chmod(self.path, 0o600)
        return existed

    def status(self) -> dict:
        """Which keys are saved — booleans only, never the values."""
        data = self._read()
        return {name: bool(data.get(name)) for name in KNOWN_KEYS}
