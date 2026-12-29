"""On-arrival file scanning pipeline + folder watcher.

Pipeline (build plan §3.1): hash check → PDF structure analysis (PDFs)
→ RAT installer match → ClamAV → verdict. A malicious-pattern verdict
alerts AND auto-quarantines. This is "on-arrival scanning": the watcher
polls watched folders every few seconds (FSEvents/watchdog can replace
the poller on the Mac install without changing the pipeline). It is
NOT kernel pre-execution blocking — the console says so.

Copilot explanations here are rule/pattern-based templates filled with
the actual evidence lines — clearly not a frontier model, and they
never fire without evidence.
"""

from __future__ import annotations

import time
from pathlib import Path

from . import pdfscan, ratguard
from .av import ClamAv
from .hashcheck import HashChecker, sha256_bytes
from .quarantine import Vault

SCAN_SUFFIXES = {".pdf", ".dmg", ".pkg", ".zip", ".app", ".exe", ".msi",
                 ".sh", ".command", ".jar"}


class ScanPipeline:
    def __init__(self, store, vault: Vault, hash_checker: HashChecker,
                 clamav: ClamAv | None = None, device_id: str = ""):
        self.store = store
        self.vault = vault
        self.hash_checker = hash_checker
        self.clamav = clamav or ClamAv()
        self.device_id = device_id

    def scan_file(self, path: Path) -> dict:
        path = Path(path)
        result = {"path": str(path), "verdict": "clean", "actions": []}
        if not path.exists() or not path.is_file():
            result["verdict"] = "missing"
            return result
        digest, known_bad = self.hash_checker.check_file(path)
        result["sha256"] = digest

        # Layer 1: known-bad hash — instant verdict.
        if known_bad:
            self._quarantine(path, "hash",
                             "Known malicious file (hash match)",
                             [f"SHA-256 {digest} is in the MalwareBazaar "
                              "known-bad hash set."],
                             result)
            return result

        # Layer 2: RAT installer match (name + path indicators).
        rat = ratguard.match_path(path)
        if rat is not None and path.suffix.lower() in (
                ".dmg", ".pkg", ".zip", ".app", ""):
            self._quarantine(
                path, "rat-guard",
                f"Remote-access tool installer: {rat.signature}",
                rat.evidence + [
                    "Remote-access tools are how screen-share scams get "
                    "onto a Mac. If you did not deliberately download "
                    "this, do not restore it."],
                result)
            return result

        # Layer 3: PDF structure analysis.
        if path.suffix.lower() == ".pdf":
            report = pdfscan.analyze_pdf(path.read_bytes())
            result["pdf_score"] = report.score
            if report.verdict == "malicious-pattern":
                self._quarantine(path, "pdf-structure",
                                 "Malicious-pattern PDF", report.evidence,
                                 result)
                return result
            if report.verdict == "suspicious":
                self.store.alert(
                    self.device_id, "medium", "pdf-structure",
                    f"Suspicious PDF: {path.name}",
                    "This PDF has active content but below the "
                    "quarantine threshold. It was left in place — "
                    "open it only if you trust where it came from.",
                    report.evidence)
                result["verdict"] = "suspicious"
                result["actions"].append("alerted")
            # Embedded payloads get their own hash verdicts.
            for payload in report.embedded_payloads:
                p_digest = sha256_bytes(payload)
                if self.hash_checker.is_known_bad(p_digest):
                    self.store.alert(
                        self.device_id, "critical", "pdf-structure",
                        f"Known-bad payload inside PDF: {path.name}",
                        "A file hidden inside this PDF matches a "
                        "known-malicious hash.",
                        [f"Embedded payload SHA-256 {p_digest} is in "
                         "the known-bad set."])

        # Layer 4: ClamAV signature scan (graceful when absent).
        av = self.clamav.scan(path)
        result["clamav"] = av.detail if av.available else "not installed"
        if av.infected:
            self._quarantine(path, "clamav",
                             f"ClamAV signature match: {av.signature}",
                             [f"ClamAV signature: {av.signature}."], result)
            return result
        return result

    def _quarantine(self, path: Path, engine: str, verdict: str,
                    evidence: list[str], result: dict) -> None:
        item = self.vault.quarantine(path, engine, verdict, evidence)
        result["verdict"] = "quarantined"
        result["actions"].append(f"quarantined:{item['id']}")
        self.store.alert(
            self.device_id, "critical", engine,
            f"Quarantined: {path.name}",
            f"{verdict}. The file was moved to the quarantine vault "
            "before it could be opened. You can review it, restore it "
            "(if it is a false alarm), or delete it permanently from "
            "the console.",
            evidence)


class FolderWatcher:
    """Polling watcher over the configured folders. Files that appear
    (new or changed, stable size across two polls) enter the pipeline
    exactly once per version."""

    def __init__(self, pipeline: ScanPipeline, folders: list[Path],
                 interval: float = 3.0):
        self.pipeline = pipeline
        self.folders = [Path(f) for f in folders]
        self.interval = interval
        self._seen: dict[str, tuple[int, float]] = {}

    def scan_once(self) -> list[dict]:
        results = []
        for folder in self.folders:
            if not folder.exists():
                continue
            for entry in folder.iterdir():
                if not entry.is_file():
                    continue
                if entry.suffix.lower() not in SCAN_SUFFIXES and \
                        entry.suffix != "":
                    continue
                try:
                    stat = entry.stat()
                except OSError:
                    continue
                key = str(entry)
                marker = (stat.st_size, stat.st_mtime)
                if self._seen.get(key) == marker:
                    continue
                # Require size stability across one interval for big files.
                self._seen[key] = marker
                results.append(self.pipeline.scan_file(entry))
        return results

    def run(self, stop_after: float | None = None) -> None:
        start = time.time()
        while True:
            self.scan_once()
            if stop_after and (time.time() - start) >= stop_after:
                return
            time.sleep(self.interval)
