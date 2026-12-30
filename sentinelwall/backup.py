"""Backup & restore of the data home (DEC-10).

A SentinelWall install's value is its local record: enrollment,
policies, alerts, audit history, settings, diagnostics, reports.
DEC-10 exports that record as one zip the owner can keep, and
restores it into a fresh install.

SECRETS ARE EXCLUDED BY DESIGN — not filtered by luck:

- feed-keys.json (the abuse.ch Auth-Key) is never archived.
- The vpn/ directory is never archived: imported .conf files and
  client.key hold WireGuard PRIVATE keys.
- device.json is archived with its per-device token REMOVED, and
  the SQLite devices rows are exported with the token column
  blanked. The token authenticates hosted sync; it is a
  credential, so it stays on the machine it belongs to. After a
  restore, the device record carries no token until the agent
  re-enrolls (enrollment reissues one) — the restore report says
  exactly that.
- The quarantine vault's stored FILES are not archived (they are
  suspected malware, chmod 000 — copying them into a portable zip
  would spread the very thing the vault contains). The vault
  manifest IS archived, so the record of what was caught survives;
  restored items are marked in the restore report as records
  whose files are not present.

What IS archived: the SQLite store (token-blanked copy), owner
profile, policies, sync settings (endpoint + on/off — no token
lives there), plugin settings, diagnostics schedule + last-run
record, risk history, VPN metadata WITHOUT configurations
(names and public summaries only — no .conf, no keys), the
scamwatch list, the Cowrie importer state, and the vault manifest.

Restore conflict rules (stated on the Backup page too):
- Restore runs only into a data home with NO owner profile yet
  (a fresh install). It never merges into, or overwrites, a
  live install's record.
- Files are written only where no file exists; the store is
  restored as sentinelwall.db only when no database exists.
- The restored device token is absent by design (see above);
  the next agent start re-enrolls and issues a fresh token.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import sqlite3
import tempfile
import time
import zipfile
from pathlib import Path

from . import __version__

MANIFEST_NAME = "manifest.json"
FORMAT = "sentinelwall-backup"
FORMAT_VERSION = 1

# Plain files copied as-is (all secret-free by construction).
PLAIN_FILES = (
    "owner.json",
    "policies.json",
    "sync.json",
    "plugins.json",
    "diagnostics-schedule.json",
    "diagnostics.json",
    "risk-history.json",
    "scamwatch.json",
    "rdap-cache.json",
    "cowrie.json",
    "cowrie-import.json",
)
# Directories whose CONTENTS are never archived, named in the
# manifest so the exclusion is auditable, not silent.
EXCLUDED = {
    "feed-keys.json": "contains the abuse.ch Auth-Key (a secret)",
    "vpn/": "contains WireGuard private keys in .conf files and "
            "client.key",
    "vault/ (stored files)": "quarantined files are suspected "
                             "malware; only the manifest is "
                             "archived",
    "device token": "the per-device sync credential is removed "
                    "from device.json and blanked in the store "
                    "copy",
}


def _safe_device_record(config) -> dict | None:
    path = Path(config.device_path)
    if not path.exists():
        return None
    try:
        record = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(record, dict):
        return None
    record = dict(record)
    record.pop("token", None)
    return record


def _store_copy_bytes(config) -> bytes | None:
    """A consistent copy of the SQLite store with the devices
    token column blanked. Uses SQLite's own backup API into a
    temp file so a live database is copied safely."""
    db_path = Path(config.db_path)
    if not db_path.exists():
        return None
    tmp = Path(tempfile.mkdtemp(prefix="sw-backup-")) / "store.db"
    try:
        src = sqlite3.connect(str(db_path))
        try:
            dst = sqlite3.connect(str(tmp))
            try:
                src.backup(dst)
                if dst.execute(
                        "SELECT name FROM sqlite_master WHERE "
                        "type='table' AND name='devices'").fetchone():
                    dst.execute("UPDATE devices SET token = ''")
                    dst.commit()
            finally:
                dst.close()
        finally:
            src.close()
        return tmp.read_bytes()
    finally:
        shutil.rmtree(tmp.parent, ignore_errors=True)


def _vpn_public_meta(config) -> dict | None:
    """VPN configuration NAMES + public summaries only. The .conf
    files (private keys) never enter the archive; this record lets
    the owner see which configurations existed so they can
    re-import them on the new machine."""
    meta_path = Path(config.data_dir) / "vpn" / "vpn.json"
    if not meta_path.exists():
        return None
    try:
        meta = json.loads(meta_path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    configs = {}
    for name, info in (meta.get("configs") or {}).items():
        configs[name] = {k: info.get(k) for k in
                         ("endpoint", "addresses", "allowed_ips",
                          "imported_at") if k in info}
    return {"configs": configs,
            "autoconnect": meta.get("autoconnect") or {},
            "note": "Configuration files themselves are NOT in "
                    "this backup — they contain private keys. "
                    "Re-import each .conf on the new machine."}


def export_backup(config, out_path: Path | None = None) -> dict:
    """Write the backup zip. Returns {path, files, manifest}."""
    data_dir = Path(config.data_dir)
    out_path = Path(out_path) if out_path else data_dir / (
        "sentinelwall-backup-"
        + time.strftime("%Y%m%d-%H%M%S") + ".zip")
    included: list[str] = []

    manifest = {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "app_version": __version__,
        "created_at": time.time(),
        "excluded": EXCLUDED,
        "files": included,
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        device = _safe_device_record(config)
        if device is not None:
            zf.writestr("device.json",
                        json.dumps(device, indent=2))
            included.append("device.json (token removed)")
        store_bytes = _store_copy_bytes(config)
        if store_bytes is not None:
            zf.writestr("sentinelwall.db", store_bytes)
            included.append("sentinelwall.db (device token blanked)")
        for name in PLAIN_FILES:
            candidate = data_dir / name
            if candidate.exists():
                zf.write(candidate, name)
                included.append(name)
        vault_manifest = data_dir / "vault" / "manifest.json"
        if vault_manifest.exists():
            zf.write(vault_manifest, "vault/manifest.json")
            included.append("vault/manifest.json (records only — "
                            "no quarantined files)")
        vpn_meta = _vpn_public_meta(config)
        if vpn_meta is not None:
            zf.writestr("vpn-public.json",
                        json.dumps(vpn_meta, indent=2))
            included.append("vpn-public.json (names + public "
                            "summaries only)")
        zf.writestr(MANIFEST_NAME, json.dumps(manifest, indent=2))
    out_path.write_bytes(buffer.getvalue())
    return {"path": str(out_path), "files": included,
            "manifest": manifest}


def read_manifest(zip_path: Path) -> dict:
    with zipfile.ZipFile(zip_path) as zf:
        raw = zf.read(MANIFEST_NAME)
    manifest = json.loads(raw)
    if manifest.get("format") != FORMAT:
        raise ValueError("That file is not a SentinelWall backup "
                         "(manifest format mismatch).")
    return manifest


def restore_backup(config, zip_path: Path) -> dict:
    """Restore into a FRESH data home (no owner profile yet).
    Refuses otherwise — a restore never overwrites a live
    install's record. Returns a report of what landed and what
    deliberately did not."""
    from .firstrun import load_owner

    if load_owner(config) is not None:
        raise ValueError(
            "This install already has an owner profile. Restore "
            "only runs into a fresh install, so a backup can "
            "never overwrite a live record. Remove the install's "
            "data folder first if you truly mean to replace it.")
    manifest = read_manifest(zip_path)
    data_dir = Path(config.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    restored: list[str] = []
    skipped: list[str] = []
    with zipfile.ZipFile(zip_path) as zf:
        names = set(zf.namelist())
        if "sentinelwall.db" in names:
            dest = data_dir / "sentinelwall.db"
            if dest.exists():
                skipped.append("sentinelwall.db (a database "
                               "already exists)")
            else:
                dest.write_bytes(zf.read("sentinelwall.db"))
                restored.append("sentinelwall.db")
        if "device.json" in names:
            dest = data_dir / "device.json"
            if dest.exists():
                skipped.append("device.json (already exists)")
            else:
                dest.write_bytes(zf.read("device.json"))
                restored.append("device.json (no token — the "
                                "agent re-enrolls and issues a "
                                "fresh one)")
        for name in PLAIN_FILES:
            if name in names:
                dest = data_dir / name
                if dest.exists():
                    skipped.append(f"{name} (already exists)")
                else:
                    dest.write_bytes(zf.read(name))
                    restored.append(name)
        if "vault/manifest.json" in names:
            vault_dir = data_dir / "vault"
            vault_dir.mkdir(parents=True, exist_ok=True)
            dest = vault_dir / "manifest.json"
            if dest.exists():
                skipped.append("vault/manifest.json (already "
                               "exists)")
            else:
                dest.write_bytes(zf.read("vault/manifest.json"))
                restored.append("vault/manifest.json (records "
                                "only — the quarantined files "
                                "themselves were not in the "
                                "backup, by design)")
    return {"restored": restored, "skipped": skipped,
            "manifest": manifest,
            "notes": [
                "Feed keys were not in the backup (secret) — "
                "paste the abuse.ch Auth-Key again in Settings.",
                "VPN configuration files were not in the backup "
                "(they contain private keys) — re-import each "
                ".conf; vpn-public.json in the archive lists "
                "what existed.",
                "The device token was not restored (credential) "
                "— the agent issues a fresh one on its next "
                "enrollment.",
            ]}
