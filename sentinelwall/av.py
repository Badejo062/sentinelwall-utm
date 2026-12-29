"""ClamAV integration — with graceful absence handling.

ClamAV is Cisco Talos's free, GPL signature engine. If clamscan is not
installed, this module reports exactly that ("not installed") and the
scan pipeline continues with the hash + structure layers. Absence is a
status, never a silent pass.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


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
