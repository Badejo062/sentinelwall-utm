"""Hosted-console sync client (Wave 5) — OPTIONAL and OFF by default.

Wave 5 adds a hosted central console (hosted-console/ in this repo,
built but not deployed — deployment is the owner's go-ahead). This
client is the only piece that could ever send device data off the
machine, so its rules are strict:

- Sync is OFF unless the owner turns it on in Settings and provides
  an endpoint. Off means off: sync_now() returns without any
  network call.
- When on, the agent sends this device's status (identity, risk
  score, recent alerts) to the owner's endpoint, authenticated with
  the device's own per-device token (Authorization: Bearer).
- The token is read from the local device record at send time. It
  is never copied into the sync settings file, never logged.
"""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

SYNC_FILENAME = "sync.json"


class SyncSettings:
    def __init__(self, config):
        self.path = Path(config.data_dir) / SYNC_FILENAME

    def load(self) -> dict:
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text())
                return {"enabled": bool(data.get("enabled", False)),
                        "endpoint": str(data.get("endpoint", ""))}
            except (OSError, json.JSONDecodeError):
                pass
        return {"enabled": False, "endpoint": ""}

    def save(self, enabled: bool, endpoint: str) -> dict:
        endpoint = (endpoint or "").strip()
        if enabled and not endpoint.startswith(("https://", "http://")):
            raise ValueError("Enter the hosted console endpoint "
                             "(a full URL) before enabling sync.")
        data = {"enabled": bool(enabled), "endpoint": endpoint}
        self.path.write_text(json.dumps(data, indent=2))
        return data


def build_payload(config, store, score: int | None = None,
                  notes: list | None = None) -> dict:
    """The status report an enrolled agent sends when sync is on.
    Contains only what the console shows: identity, score, alerts."""
    device = {}
    if config.device_path.exists():
        try:
            device = json.loads(config.device_path.read_text())
        except (OSError, json.JSONDecodeError):
            device = {}
    if score is None:
        from .agent import risk_score
        from .feedkeys import FeedKeys
        from .feeds import FeedManager
        feeds = FeedManager(config.feeds_dir,
                            auth_key=FeedKeys(config).get("abusech"))
        score, notes = risk_score({"feeds": feeds, "store": store})
    alerts = [{k: a[k] for k in
               ("ts", "severity", "engine", "title", "explanation")}
              for a in store.alerts(limit=50)]
    return {
        "device": {k: device.get(k) for k in
                   ("device_id", "hostname", "os", "os_version", "mac",
                    "ips", "agent_version", "enrolled_at", "last_seen")},
        "risk_score": score,
        "risk_notes": notes or [],
        "alerts": alerts,
    }


def sync_now(config, store, opener=None) -> dict:
    """Send one status report IF sync is enabled. The off-by-default
    behaviour is the contract: disabled → no network call at all."""
    settings = SyncSettings(config).load()
    if not settings["enabled"]:
        return {"sent": False,
                "reason": "sync is off — nothing was sent. Sync is "
                          "off by default and only the owner can "
                          "enable it (Settings)."}
    endpoint = settings["endpoint"]
    if not endpoint:
        return {"sent": False,
                "reason": "sync is enabled but no endpoint is set."}
    if not config.device_path.exists():
        return {"sent": False,
                "reason": "this device is not enrolled yet, so it "
                          "has no token to authenticate with."}
    device = json.loads(config.device_path.read_text())
    token = device.get("token", "")
    payload = build_payload(config, store)
    body = json.dumps(payload).encode()
    req = urllib.request.Request(
        endpoint, data=body, method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {token}"})
    opener = opener or urllib.request.urlopen
    try:
        with opener(req, timeout=20) as resp:
            return {"sent": True, "status": resp.status,
                    "reason": f"Report accepted by {endpoint}."}
    except Exception as exc:  # honest failure, token never included
        return {"sent": False,
                "reason": f"sync failed: {exc.__class__.__name__}: "
                          f"{exc}"}
