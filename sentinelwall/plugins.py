"""Plugin Center — the feature registry (DEC-10).

Benchmark consoles (Sophos Central, FortiAnalyzer, Nebula) treat
capabilities as manageable modules with visible state. DEC-10 gives
SentinelWall the same discipline for the modules that ACTUALLY
exist in this codebase — no registry entry is created for a feature
that is not built:

    copilot             plain-English alert help + Check-this-message
    scamwatch           typosquat watch + RDAP age signals
    cowrie              the Cowrie honeypot log importer
    replay              attack replay from the store's own records
    compliance          NIST CSF / HIPAA snapshot generation
    hosted-sync         the Wave 5 hosted-console sync client
    diagnostics-sched   scheduled Diagnostics runs + weekly report

Each module can be turned off by the owner. Off is enforced
SERVER-SIDE, not by hiding links: the console refuses the module's
pages and actions with an explanation (the enforcement lives in
console/app.py, which consults this module on every request), and
the agent skips a disabled module's scheduled work. A module's card
also reports an honest status — "active", "off", or "not
configured" with the reason (for example the Cowrie importer with
no log path set is not configured, and says so).

Settings live in <data_dir>/plugins.json. A corrupt file reads as
"all defaults" (every module on) and is never silently rewritten;
the toggle write is atomic.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

PLUGINS_FILENAME = "plugins.json"

# id -> (title, what it does, console paths it owns)
MODULES: dict[str, dict] = {
    "copilot": {
        "title": "Copilot",
        "detail": "Plain-English explanations and suggested next "
                  "steps on the Alerts page, plus the "
                  "Check-this-message analyzer.",
        "paths": ("/copilot",),
        "posts": ("/copilot/check",),
    },
    "scamwatch": {
        "title": "Scam watch",
        "detail": "Typosquat / lookalike-domain watch over an "
                  "owner-kept domain list, with RDAP "
                  "registration-age signals (warn-first).",
        "paths": ("/scamwatch",),
        "posts": ("/scamwatch/add", "/scamwatch/remove",
                  "/scamwatch/check", "/scamwatch/scan"),
    },
    "cowrie": {
        "title": "Honeypot importer (Cowrie)",
        "detail": "Imports real Cowrie honeypot JSON log lines "
                  "and turns them into alerts. Cowrie itself is a "
                  "separate program; this module is the importer.",
        "paths": ("/honeypot",),
        "posts": ("/honeypot/path", "/honeypot/import"),
    },
    "replay": {
        "title": "Attack Replay",
        "detail": "Reconstructs the hour around an alert from the "
                  "store's own DNS, event, alert, and audit rows.",
        "paths": ("/replay",),
        "posts": (),
    },
    "compliance": {
        "title": "Compliance snapshots",
        "detail": "NIST CSF + HIPAA snapshots scored from real "
                  "device state, exportable as Markdown "
                  "(identifiers masked, DEC-07).",
        "paths": ("/compliance", "/compliance/export.md"),
        "posts": (),
    },
    "hosted-sync": {
        "title": "Hosted sync (Wave 5)",
        "detail": "The sync client for the hosted central "
                  "console. The console is built but NOT deployed; "
                  "sync itself is also off unless enabled in "
                  "Settings — two separate switches, both honest.",
        "paths": (),
        "posts": ("/settings/sync", "/settings/sync/now"),
    },
    "diagnostics-sched": {
        "title": "Scheduled diagnostics & weekly report",
        "detail": "Owner-scheduled automatic Diagnostics runs "
                  "(failures raise alerts) and the Weekly Security "
                  "Report generated from real store data.",
        "paths": ("/report",),
        "posts": ("/report/schedule",),
    },
}


class PluginSettings:
    """On/off state per module, persisted in plugins.json."""

    def __init__(self, config):
        self.path = Path(config.data_dir) / PLUGINS_FILENAME

    def _read(self) -> dict:
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text())
                if isinstance(data, dict):
                    return data
            except (OSError, json.JSONDecodeError):
                pass
        return {}

    def enabled(self, module_id: str) -> bool:
        """Default ON for every registered module; an unknown id
        is a programming error, not a setting."""
        if module_id not in MODULES:
            raise KeyError(f"unknown plugin module: {module_id}")
        return bool(self._read().get(module_id, True))

    def set_enabled(self, module_id: str, enabled: bool) -> dict:
        if module_id not in MODULES:
            raise KeyError(f"unknown plugin module: {module_id}")
        data = self._read()
        data[module_id] = bool(enabled)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2))
        os.replace(tmp, self.path)
        return self.states()

    def states(self) -> dict[str, bool]:
        data = self._read()
        return {mid: bool(data.get(mid, True)) for mid in MODULES}

    def module_for_path(self, path: str) -> str | None:
        """Which module owns this console path (page or action),
        or None when the path is core (not a plugin surface)."""
        for mid, info in MODULES.items():
            if path in info["paths"] or path in info["posts"]:
                return mid
        return None


def module_status(config, store=None) -> list[dict]:
    """Per-module honest status rows for the Plugins page:
    state is 'off' (owner-disabled), 'active', or
    'not-configured' with the reason. Configuration probes read
    the modules' own real state — never assumptions."""
    settings = PluginSettings(config)
    states = settings.states()
    rows: list[dict] = []
    for mid, info in MODULES.items():
        row = {"id": mid, "title": info["title"],
               "detail": info["detail"],
               "enabled": states[mid], "state": "active",
               "reason": ""}
        if not states[mid]:
            row["state"] = "off"
            row["reason"] = "Turned off by the owner in the " \
                            "Plugin Center. Its pages and actions " \
                            "refuse while it is off."
        elif mid == "cowrie":
            from .cowrie import CowrieConfig

            status = CowrieConfig(config).status()
            if status["state"] != "connected":
                row["state"] = "not-configured"
                row["reason"] = status["detail"]
        elif mid == "hosted-sync":
            from .sync import SyncSettings

            sync = SyncSettings(config).load()
            if not sync["enabled"]:
                row["state"] = "not-configured"
                row["reason"] = (
                    "Sync is off in Settings (its own switch), "
                    "and the hosted console is not deployed — "
                    "both are owner decisions, stated here rather "
                    "than hidden.")
        elif mid == "diagnostics-sched":
            from .reports import DiagnosticsSchedule

            sched = DiagnosticsSchedule(config).load()
            if not sched["enabled"]:
                row["state"] = "not-configured"
                row["reason"] = (
                    "No automatic schedule is set. Diagnostics "
                    "still runs from its page whenever you press "
                    "the button; set a schedule on the Weekly "
                    "Report page to automate it.")
        rows.append(row)
    return rows
