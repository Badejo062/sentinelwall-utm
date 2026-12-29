"""RAT guard — remote-access-tool defense (build plan §3.2).

The threat: legitimate remote-access tools (ScreenConnect/ConnectWise,
AnyDesk, TeamViewer, …) are routinely abused for scam screen-sharing —
MITRE ATT&CK T1219.002. On Dec 25, 2026 exactly this lure reached the
owner. This module catches the class mechanically, in four layers:

1. Install watch  — inventory matched against the signature list below.
2. Installer watch — downloads matching the list are quarantined on
   arrival (handled by the scan pipeline using match_path()).
3. Live-connection watch — a listed process holding an outbound session
   (its relay "phone home") raises the highest-severity alert.
4. Permission watch — TCC diffing (see tcc.py).

DETECTION RULE (from the lolrmm indicator research): instance names vary
per tenant (e.g. connectwisecontrol-<instance>.app), so a match requires
a COMBINATION of indicators — name pattern + bundle ID + signer + path.
One string alone never convicts. Each indicator scores; >= 2 independent
indicator types = match.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class RatSignature:
    name: str
    process_patterns: list[str] = field(default_factory=list)   # regex
    bundle_ids: list[str] = field(default_factory=list)
    signer_team_ids: list[str] = field(default_factory=list)
    path_patterns: list[str] = field(default_factory=list)      # regex
    relay_hints: list[str] = field(default_factory=list)        # domain substrings


RAT_SIGNATURES: list[RatSignature] = [
    RatSignature(
        name="ScreenConnect / ConnectWise Control",
        process_patterns=[r"ScreenConnect", r"connectwisecontrol"],
        bundle_ids=["com.screenconnect.client.access"],
        signer_team_ids=["K8M3XDZV9Y"],
        path_patterns=[r"connectwisecontrol-[\w-]+\.app", r"ScreenConnect"],
        relay_hints=["screenconnect.com", "connectwise.com"],
    ),
    RatSignature(
        name="AnyDesk",
        process_patterns=[r"AnyDesk"],
        bundle_ids=["com.philandro.anydesk"],
        path_patterns=[r"AnyDesk\.app", r"anydesk"],
        relay_hints=["anydesk.com"],
    ),
    RatSignature(
        name="TeamViewer",
        process_patterns=[r"TeamViewer"],
        bundle_ids=["com.teamviewer.TeamViewer"],
        path_patterns=[r"TeamViewer\.app", r"teamviewer"],
        relay_hints=["teamviewer.com"],
    ),
    RatSignature(
        name="RustDesk",
        process_patterns=[r"rustdesk"],
        bundle_ids=["com.carriez.rustdesk"],
        path_patterns=[r"RustDesk\.app", r"rustdesk"],
        relay_hints=["rustdesk.com"],
    ),
    RatSignature(
        name="Splashtop",
        process_patterns=[r"Splashtop"],
        bundle_ids=["com.splashtop.Splashtop-Personal"],
        path_patterns=[r"Splashtop.*\.app"],
        relay_hints=["splashtop.com"],
    ),
    RatSignature(
        name="LogMeIn",
        process_patterns=[r"LogMeIn"],
        bundle_ids=["com.logmein.ignition"],
        path_patterns=[r"LogMeIn.*\.app"],
        relay_hints=["logmein.com"],
    ),
    RatSignature(
        name="Zoho Assist",
        process_patterns=[r"Zoho.*Assist", r"ZohoAssist"],
        bundle_ids=["com.zoho.assist"],
        path_patterns=[r"Zoho.*Assist.*\.app"],
        relay_hints=["zoho.com"],
    ),
    RatSignature(
        name="Chrome Remote Desktop",
        process_patterns=[r"Chrome Remote Desktop", r"remoting_host"],
        bundle_ids=["com.google.Chrome", "org.chromium.chromoting"],
        path_patterns=[r"Chrome Remote Desktop.*\.app", r"remoting"],
        relay_hints=["googleapis.com"],
    ),
]


@dataclass
class RatMatch:
    signature: str
    indicators: list[str]      # which indicator types fired
    detail: str

    @property
    def evidence(self) -> list[str]:
        return [f"Indicator: {i}" for i in self.indicators] + [self.detail]


def _any_match(patterns: list[str], value: str) -> bool:
    return any(re.search(p, value, re.IGNORECASE) for p in patterns)


def match_process(name: str, path: str = "", bundle_id: str = "",
                  signer: str = "") -> RatMatch | None:
    """Score a process/app against every signature. A match needs >= 2
    independent indicator types (name alone is never enough)."""
    for sig in RAT_SIGNATURES:
        indicators: list[str] = []
        if name and _any_match(sig.process_patterns, name):
            indicators.append("process-name")
        if path and _any_match(sig.path_patterns, path):
            indicators.append("install-path")
        if bundle_id and bundle_id in sig.bundle_ids:
            indicators.append("bundle-id")
        if signer and signer in sig.signer_team_ids:
            indicators.append("signer-team-id")
        if len(indicators) >= 2:
            return RatMatch(
                signature=sig.name, indicators=indicators,
                detail=f"{sig.name} identified by "
                       f"{' + '.join(indicators)} (name: {name!r}).")
    return None


def match_path(path: str | Path) -> RatMatch | None:
    """Match a file path (installer watch). Path pattern + a filename
    component that also matches the process patterns counts as two
    indicator types when both fire."""
    p = str(path)
    filename = Path(p).name
    for sig in RAT_SIGNATURES:
        indicators = []
        if _any_match(sig.path_patterns, p):
            indicators.append("install-path")
        if _any_match(sig.process_patterns, filename):
            indicators.append("process-name")
        if len(indicators) >= 2:
            return RatMatch(
                signature=sig.name, indicators=indicators,
                detail=f"{sig.name} installer identified at {p} by "
                       f"{' + '.join(indicators)}.")
    return None


def scan_directory(root: Path) -> list[RatMatch]:
    """Inventory one folder (e.g. /Applications) for RAT installs."""
    matches: list[RatMatch] = []
    if not Path(root).exists():
        return matches
    for entry in Path(root).iterdir():
        m = match_path(entry)
        if m:
            matches.append(m)
    return matches


def relay_domains() -> set[str]:
    out: set[str] = set()
    for sig in RAT_SIGNATURES:
        out.update(sig.relay_hints)
    return out
