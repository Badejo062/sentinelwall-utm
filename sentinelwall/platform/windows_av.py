"""Windows antivirus — ClamAV on Windows + Windows Defender (Wave 2).

Two real engines exist on a Windows machine, and this module reports
both honestly:

1. **ClamAV** — the same signature engine as on macOS, via the
   ClamAV for Windows installer (clamscan.exe, normally in
   C:\\Program Files\\ClamAV) or ClamWin. Detection checks PATH and
   the standard install paths; signature freshness is read from the
   real database files, exactly as on macOS.
2. **Windows Defender** — built into Windows. SentinelWall READS its
   status through the Defender PowerShell cmdlet
   `Get-MpComputerStatus` (parsed as JSON) and never changes a
   Defender setting. When the cmdlet is unavailable — third-party
   antivirus has taken over, PowerShell is missing, or this is not
   Windows — the state says "unavailable" and gives the reason class,
   never a guess.

`WindowsAv` subclasses the macOS ClamAv engine, so the scan pipeline
and the console keep one interface: scan() runs ClamAV when it is
installed (on arrival, as everywhere in this product); when it is
not, scan() reports "not installed" and the hash + structure layers
carry on — absence is a status, never a silent pass.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from ..av import SIGNATURE_FILES, ClamAv

_PROGRAM_FILES = os.environ.get("ProgramFiles", r"C:\Program Files")
_PROGRAM_FILES_X86 = os.environ.get("ProgramFiles(x86)",
                                    r"C:\Program Files (x86)")
_PROGRAM_DATA = os.environ.get("ProgramData", r"C:\ProgramData")

CLAMSCAN_PATHS = [
    Path(_PROGRAM_FILES) / "ClamAV" / "clamscan.exe",
    Path(_PROGRAM_FILES_X86) / "ClamAV" / "clamscan.exe",
    Path(_PROGRAM_FILES_X86) / "ClamWin" / "bin" / "clamscan.exe",
]

WINDOWS_SIGNATURE_DIRS = [
    Path(_PROGRAM_FILES) / "ClamAV" / "database",
    Path(_PROGRAM_DATA) / "ClamAV",
    Path(_PROGRAM_DATA) / "ClamWin" / "db",
]


def parse_defender_status(text: str) -> dict | None:
    """Parse `Get-MpComputerStatus | ConvertTo-Json` output into the
    fields the console shows. None when the output is not the JSON
    object the cmdlet produces — never guessed."""
    try:
        data = json.loads(text or "")
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict) or "AMServiceEnabled" not in data:
        return None
    return {
        "am_service_enabled": bool(data.get("AMServiceEnabled")),
        "antivirus_enabled": bool(data.get("AntivirusEnabled")),
        "antispyware_enabled": bool(data.get("AntispywareEnabled")),
        "realtime_protection_enabled":
            bool(data.get("RealTimeProtectionEnabled")),
        "behavior_monitor_enabled": bool(data.get("BehaviorMonitorEnabled")),
        "ioav_protection_enabled": bool(data.get("IoavProtectionEnabled")),
        "nis_enabled": bool(data.get("NISEnabled")),
        "signature_version": data.get("AntivirusSignatureVersion") or "",
        "signature_last_updated":
            data.get("AntivirusSignatureLastUpdated") or "",
        "quick_scan_age_days": data.get("QuickScanAge"),
        "full_scan_age_days": data.get("FullScanAge"),
    }


def _default_run(argv: list[str], timeout: int = 30):
    return subprocess.run(argv, capture_output=True, text=True,
                          timeout=timeout)


def defender_status(run=None) -> dict:
    """Live Windows Defender status, or an honest unavailable state.

    Returns {"state": "available", ...fields} or
    {"state": "unavailable", "reason": ...}."""
    run = run or _default_run
    argv = ["powershell", "-NoProfile", "-NonInteractive", "-Command",
            "Get-MpComputerStatus | ConvertTo-Json -Compress"]
    try:
        proc = run(argv)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"state": "unavailable",
                "reason": f"PowerShell could not be run ({exc}); "
                          "Defender status cannot be read here."}
    if proc.returncode != 0:
        return {"state": "unavailable",
                "reason": "The Defender status cmdlet "
                          "(Get-MpComputerStatus) did not run — on "
                          "this machine Defender may be replaced by a "
                          "third-party antivirus, or the Defender "
                          "PowerShell module is not present. Status "
                          "not assumed."}
    parsed = parse_defender_status(proc.stdout or "")
    if parsed is None:
        return {"state": "unavailable",
                "reason": "The Defender cmdlet answered in a shape "
                          "SentinelWall does not recognise, so no "
                          "status is claimed."}
    return {"state": "available", **parsed}


class WindowsAv(ClamAv):
    """ClamAv interface, Windows detection, plus Defender status."""

    def __init__(self, which=None, exists=None, run=None):
        self._which = which or shutil.which
        self._exists = exists or (lambda p: Path(p).exists())
        self._run = run or _default_run
        self.binary = (self._which("clamscan") or
                       self._which("clamscan.exe") or
                       self._standard_path())

    def _standard_path(self) -> str | None:
        for path in CLAMSCAN_PATHS:
            if self._exists(path):
                return str(path)
        return None

    def signature_status(self, dirs=None) -> dict:
        return super().signature_status(
            dirs if dirs is not None else WINDOWS_SIGNATURE_DIRS)

    def update_signatures(self) -> dict:
        """Run freshclam.exe (ships with ClamAV for Windows) when it
        can be found — beside clamscan, or on PATH. Honest either way."""
        freshclam = self._which("freshclam") or self._which("freshclam.exe")
        if not freshclam and self.binary:
            sibling = Path(self.binary).with_name("freshclam.exe")
            if self._exists(sibling):
                freshclam = str(sibling)
        if not self.available() or not freshclam:
            return {"ok": False,
                    "reason": "freshclam is not installed (it ships "
                              "with ClamAV), so signatures cannot be "
                              "updated from here."}
        try:
            proc = self._run([freshclam], timeout=600)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "reason": f"freshclam failed to run: {exc}"}
        output = ((proc.stdout or "") + (proc.stderr or "")).strip()
        return {"ok": proc.returncode == 0,
                "reason": output[-2000:] if output else
                          f"freshclam exited {proc.returncode}"}

    def defender(self) -> dict:
        return defender_status(run=self._run)

    def status(self) -> str:
        if self.available():
            return f"installed ({self.binary})"
        defender = self.defender()
        if defender["state"] == "available" and \
                defender.get("antivirus_enabled"):
            return ("ClamAV not installed — Windows Defender is the "
                    "active antivirus on this machine")
        return "not installed — hash and structure layers only"

    # SIGNATURE_FILES is re-exported for callers that build custom
    # directory lists; the freshness logic itself is ClamAv's.
    signature_files = SIGNATURE_FILES
