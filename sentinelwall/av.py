"""ClamAV integration — with graceful absence handling.

ClamAV is Cisco Talos's free, GPL signature engine. If clamscan is not
installed, this module reports exactly that ("not installed") and the
scan pipeline continues with the hash + structure layers. Absence is a
status, never a silent pass.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

# Where ClamAV keeps its signature databases, most specific first.
# Freshness is read from the real files — never assumed.
SIGNATURE_DIRS = [
    Path("/var/lib/clamav"),
    Path("/usr/local/share/clamav"),
    Path("/opt/homebrew/var/lib/clamav"),
    Path("/usr/share/clamav"),
    Path.home() / ".clamav",
]
SIGNATURE_FILES = ("main.cvd", "main.cld", "daily.cvd", "daily.cld",
                   "bytecode.cvd", "bytecode.cld")


@dataclass
class AvResult:
    available: bool
    infected: bool = False
    signature: str | None = None
    detail: str = ""


class ClamAv:
    def __init__(self):
        self.binary = shutil.which("clamscan")

    def available(self) -> bool:
        return self.binary is not None

    def status(self) -> str:
        if self.available():
            return f"installed ({self.binary})"
        return "not installed — hash and structure layers only"

    def version(self) -> dict | None:
        """Parse `clamscan --version`, e.g.
        'ClamAV 1.4.2/27654/Fri Jun 13 08:00:00 2025' ->
        {engine, database, database_date}. None when not installed
        or the output is not understood — never guessed."""
        if not self.available():
            return None
        try:
            proc = subprocess.run([self.binary, "--version"],
                                  capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.SubprocessError):
            return None
        m = re.match(r"ClamAV\s+([\d.]+)/(\d+)/(.+)", proc.stdout.strip())
        if not m:
            return None
        return {"engine": m.group(1), "database": m.group(2),
                "database_date": m.group(3).strip()}

    def signature_status(self, dirs: list[Path] | None = None) -> dict:
        """Real signature-file state: which database files exist,
        where, and how old the freshest one is. When ClamAV is absent
        or no database is found, the state says exactly that."""
        if not self.available():
            return {"state": "not installed", "files": [],
                    "freshest_age_days": None, "directory": None}
        for directory in (dirs if dirs is not None else SIGNATURE_DIRS):
            directory = Path(directory)
            found = []
            for name in SIGNATURE_FILES:
                p = directory / name
                if p.exists():
                    found.append({"name": name, "path": str(p),
                                  "modified": p.stat().st_mtime})
            if found:
                freshest = max(f["modified"] for f in found)
                return {"state": "present", "files": found,
                        "freshest_age_days":
                            (time.time() - freshest) / 86400.0,
                        "directory": str(directory)}
        return {"state": "no signature database found", "files": [],
                "freshest_age_days": None, "directory": None}

    def update_signatures(self) -> dict:
        """Run freshclam when it is available. Honest result either
        way; a freshclam failure (permissions, no network) is
        reported, not hidden."""
        freshclam = shutil.which("freshclam")
        if not self.available() or not freshclam:
            return {"ok": False,
                    "reason": "freshclam is not installed (it ships "
                              "with ClamAV), so signatures cannot be "
                              "updated from here."}
        try:
            proc = subprocess.run([freshclam], capture_output=True,
                                  text=True, timeout=600)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "reason": f"freshclam failed to run: {exc}"}
        output = (proc.stdout + proc.stderr).strip()
        return {"ok": proc.returncode == 0,
                "reason": output[-2000:] if output else
                          f"freshclam exited {proc.returncode}"}

    def scan(self, path: Path) -> AvResult:
        if not self.available():
            return AvResult(available=False,
                            detail="ClamAV (clamscan) is not installed.")
        proc = subprocess.run(
            [self.binary, "--no-summary", str(path)],
            capture_output=True, text=True, timeout=300)
        # clamscan exit codes: 0 = clean, 1 = infected, 2 = error
        if proc.returncode == 1:
            sig = None
            for line in proc.stdout.splitlines():
                if "FOUND" in line:
                    sig = line.split(":")[-1].replace("FOUND", "").strip()
            return AvResult(available=True, infected=True, signature=sig,
                            detail=proc.stdout.strip())
        if proc.returncode == 0:
            return AvResult(available=True, infected=False,
                            detail="ClamAV: no signature match.")
        return AvResult(available=True, infected=False,
                        detail=f"ClamAV error (exit {proc.returncode}): "
                               f"{proc.stderr.strip()}")
