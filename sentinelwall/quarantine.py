"""Quarantine vault — the contract for everything caught (plan §3.3).

- A caught file is MOVED into the vault, stored under its SHA-256 name,
  permissions stripped to 000 (never executable in the vault).
- A JSON manifest records: original name/path, hash, size, where it
  came from (macOS "Where from" xattr when present), which engine
  caught it, the verdict, and the evidence.
- Restore returns the file and logs the override (for false positives).
- Delete is the owner's explicit action only: the file is overwritten
  with random bytes, then unlinked (secure remove). Nothing is ever
  silently deleted.
- Every vault action is audit-logged.
"""

from __future__ import annotations

import json
import os
import plistlib
import shutil
import subprocess
import time
from pathlib import Path

from .hashcheck import sha256_file

MANIFEST_NAME = "manifest.json"


def where_from(path: Path) -> str | None:
    """Read the macOS com.apple.metadata:kMDItemWhereFroms xattr — the
    download source URL macOS records for browser downloads. Returns
    None off macOS or when the attribute is absent (stated honestly
    in the console as "not recorded")."""
    try:
        proc = subprocess.run(
            ["xattr", "-p", "com.apple.metadata:kMDItemWhereFroms", str(path)],
            capture_output=True, timeout=5)
        if proc.returncode != 0 or not proc.stdout:
            return None
        values = plistlib.loads(proc.stdout)
        if isinstance(values, list) and values:
            return str(values[0])
    except (OSError, subprocess.SubprocessError, plistlib.InvalidFileException,
            ValueError):
        return None
    return None


class Vault:
    def __init__(self, vault_dir: Path, store=None):
        self.vault_dir = Path(vault_dir)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.manifest_path = self.vault_dir / MANIFEST_NAME
        self.store = store

    # -- manifest --------------------------------------------------------
    def _load(self) -> dict:
        """Load the manifest. A corrupt manifest (torn write, disk
        error) used to raise on EVERY vault operation — the owner
        could not even view the vault. Now the damaged file is
        moved aside (preserved, never deleted) and the vault
        starts from an empty manifest; the stored files themselves
        are untouched on disk."""
        if not self.manifest_path.exists():
            return {"items": {}}
        try:
            data = json.loads(self.manifest_path.read_text())
            if not isinstance(data, dict) \
                    or not isinstance(data.get("items"), dict):
                raise ValueError("manifest has no items table")
            return data
        except (OSError, ValueError):
            aside = self.manifest_path.with_name(
                f"{MANIFEST_NAME}.corrupt-{int(time.time())}")
            try:
                os.replace(self.manifest_path, aside)
            except OSError:
                pass
            return {"items": {}}

    def _save(self, manifest: dict) -> None:
        # Atomic replace, so a crash mid-save cannot tear the
        # manifest the recovery path above then has to forgive.
        tmp = self.manifest_path.with_name(MANIFEST_NAME + ".tmp")
        tmp.write_text(json.dumps(manifest, indent=2))
        os.replace(tmp, self.manifest_path)

    def items(self) -> list[dict]:
        manifest = self._load()
        return sorted(manifest["items"].values(),
                      key=lambda i: i["quarantined_at"], reverse=True)

    def get(self, item_id: str) -> dict | None:
        return self._load()["items"].get(item_id)

    # -- actions ---------------------------------------------------------
    def quarantine(self, path: Path, engine: str, verdict: str,
                   evidence: list[str]) -> dict:
        path = Path(path)
        digest = sha256_file(path)
        source = where_from(path)
        item_id = digest[:16]
        stored_name = f"{digest}{path.suffix}.quarantined"
        dest = self.vault_dir / stored_name
        size = path.stat().st_size
        shutil.move(str(path), str(dest))
        os.chmod(dest, 0o000)
        item = {
            "id": item_id,
            "original_name": path.name,
            "original_path": str(path),
            "stored_name": stored_name,
            "sha256": digest,
            "size": size,
            "where_from": source,
            "engine": engine,
            "verdict": verdict,
            "evidence": evidence,
            "quarantined_at": time.time(),
            "status": "quarantined",
        }
        manifest = self._load()
        manifest["items"][item_id] = item
        self._save(manifest)
        if self.store:
            self.store.audit("agent", "file_quarantined", {
                "id": item_id, "name": item["original_name"],
                "sha256": digest, "engine": engine, "verdict": verdict})
        return item

    def restore(self, item_id: str, actor: str = "owner") -> dict:
        manifest = self._load()
        item = manifest["items"].get(item_id)
        if item is None or item["status"] != "quarantined":
            raise KeyError(f"no quarantined item {item_id}")
        src = self.vault_dir / item["stored_name"]
        dest = Path(item["original_path"])
        dest.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(src, 0o644)
        shutil.move(str(src), str(dest))
        item["status"] = "restored"
        item["restored_at"] = time.time()
        self._save(manifest)
        if self.store:
            self.store.audit(actor, "file_restored", {
                "id": item_id, "name": item["original_name"],
                "sha256": item["sha256"]})
        return item

    def secure_delete(self, item_id: str, actor: str = "owner") -> dict:
        manifest = self._load()
        item = manifest["items"].get(item_id)
        if item is None or item["status"] != "quarantined":
            raise KeyError(f"no quarantined item {item_id}")
        target = self.vault_dir / item["stored_name"]
        if target.exists():
            size = target.stat().st_size
            os.chmod(target, 0o600)
            with open(target, "r+b") as fh:
                fh.write(os.urandom(size))
                fh.flush()
                os.fsync(fh.fileno())
            target.unlink()
        item["status"] = "deleted"
        item["deleted_at"] = time.time()
        self._save(manifest)
        if self.store:
            self.store.audit(actor, "file_deleted", {
                "id": item_id, "name": item["original_name"],
                "sha256": item["sha256"]})
        return item
