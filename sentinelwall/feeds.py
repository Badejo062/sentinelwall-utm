"""Threat-intel blocklists: loading, fetching, and honest feed status.

Lists (all free; licenses noted in the build plan §7):
- StevenBlack unified hosts (ads/trackers/malware domains, hosts format)
- URLhaus domain list (abuse.ch; malware-distribution domains, CSV).
  NOTE (encountered Dec 28, 2026): the public downloads endpoints now
  return HTTP 410 — abuse.ch moved URLhaus exports behind its free
  Auth-Key API. This adapter stays correct for the CSV format; the feed
  honestly reports "not yet fetched" until the owner's free abuse.ch
  account exists (plan §9 decision 2 / issue I-03).
- A local MalwareBazaar-style SHA-256 hash set (plain text / CSV)

Feed status is REAL: a feed is "current" only if a fetch actually
succeeded and wrote a file with a timestamp. If a fetch has never
succeeded, status says "not yet fetched" — never a fabricated date.
"""

from __future__ import annotations

import csv
import io
import json
import time
import urllib.request
from pathlib import Path

FEED_SOURCES = {
    "stevenblack": {
        "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "format": "hosts",
        "label": "StevenBlack unified hosts",
    },
    "urlhaus": {
        "url": "https://urlhaus.abuse.ch/downloads/csv_recent/",
        "format": "urlhaus_csv",
        "label": "URLhaus (abuse.ch) recent malware URLs",
    },
}


def parse_hosts(text: str) -> set[str]:
    """Parse a hosts-format file (0.0.0.0 domain / 127.0.0.1 domain)."""
    domains: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1"):
            d = parts[1].lower()
            if d not in ("localhost", "broadcasthost"):
                domains.add(d)
    return domains


def parse_urlhaus_csv(text: str) -> tuple[set[str], set[str]]:
    """Parse URLhaus CSV → (domains, urls). Comment lines start with #."""
    domains: set[str] = set()
    urls: set[str] = set()
    body = "\n".join(l for l in text.splitlines() if not l.startswith("#"))
    for row in csv.reader(io.StringIO(body)):
        if len(row) >= 3 and row[2].startswith(("http://", "https://")):
            url = row[2].strip()
            urls.add(url)
            host = url.split("/")[2].split(":")[0].lower()
            if host:
                domains.add(host)
    return domains, urls


def parse_hash_set(text: str) -> set[str]:
    """Parse a hash list: one SHA-256 per line, or MalwareBazaar CSV
    (first data column may be quoted; we accept any 64-hex token)."""
    import re

    hashes: set[str] = set()
    for token in re.findall(r"\b[0-9a-fA-F]{64}\b", text):
        hashes.add(token.lower())
    return hashes


class Blocklist:
    """Merged view of feed domains + policy domains, with provenance."""

    def __init__(self):
        self.feed_domains: dict[str, str] = {}   # domain -> feed name
        self.policy_domains: set[str] = set()
        self.known_bad_ips: set[str] = set()

    def add_feed(self, feed_name: str, domains: set[str]) -> None:
        for d in domains:
            self.feed_domains.setdefault(d.lower(), feed_name)

    def is_blocked(self, domain: str) -> tuple[bool, str | None]:
        """Returns (blocked, source). Matches the domain and its parents:
        blocking example.com also sinks ads.example.com."""
        d = domain.lower().rstrip(".")
        parts = d.split(".")
        for i in range(len(parts) - 1):
            candidate = ".".join(parts[i:])
            if candidate in self.policy_domains:
                return True, "policy"
            if candidate in self.feed_domains:
                return True, self.feed_domains[candidate]
        return False, None

    def __len__(self) -> int:
        return len(self.feed_domains) + len(self.policy_domains)


class FeedManager:
    def __init__(self, feeds_dir: Path):
        self.feeds_dir = Path(feeds_dir)
        self.feeds_dir.mkdir(parents=True, exist_ok=True)
        self.status_path = self.feeds_dir / "feed-status.json"

    # -- status ----------------------------------------------------------
    def _status(self) -> dict:
        if self.status_path.exists():
            return json.loads(self.status_path.read_text())
        return {}

    def feed_status(self) -> list[dict]:
        """One row per feed: real last-success timestamp or honest
        'not yet fetched'."""
        status = self._status()
        rows = []
        for name, meta in FEED_SOURCES.items():
            entry = status.get(name)
            rows.append({
                "name": name,
                "label": meta["label"],
                "state": "current" if entry else "not yet fetched",
                "last_fetched": entry["fetched_at"] if entry else None,
                "entries": entry["entries"] if entry else 0,
            })
        hb = status.get("malwarebazaar_hashes")
        rows.append({
            "name": "malwarebazaar_hashes",
            "label": "MalwareBazaar SHA-256 hash set (local copy)",
            "state": "current" if hb else "not yet fetched",
            "last_fetched": hb["fetched_at"] if hb else None,
            "entries": hb["entries"] if hb else 0,
        })
        return rows

    # -- loading ---------------------------------------------------------
    def load_blocklist(self) -> Blocklist:
        bl = Blocklist()
        sb = self.feeds_dir / "stevenblack.hosts"
        if sb.exists():
            bl.add_feed("stevenblack", parse_hosts(sb.read_text(errors="replace")))
        uh = self.feeds_dir / "urlhaus.csv"
        if uh.exists():
            domains, _ = parse_urlhaus_csv(uh.read_text(errors="replace"))
            bl.add_feed("urlhaus", domains)
        return bl

    def load_hash_set(self) -> set[str]:
        p = self.feeds_dir / "malwarebazaar_hashes.txt"
        if p.exists():
            return parse_hash_set(p.read_text(errors="replace"))
        return set()

    # -- fetching --------------------------------------------------------
    def fetch_feed(self, name: str, timeout: int = 30) -> dict:
        """Fetch one feed. Returns a result dict; on failure the feed's
        status stays whatever it honestly was before."""
        meta = FEED_SOURCES[name]
        req = urllib.request.Request(
            meta["url"], headers={"User-Agent": "SentinelWallUTM/0.1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", errors="replace")
        if meta["format"] == "hosts":
            entries = len(parse_hosts(text))
            dest = self.feeds_dir / "stevenblack.hosts"
        else:
            domains, urls = parse_urlhaus_csv(text)
            entries = len(urls)
            dest = self.feeds_dir / "urlhaus.csv"
        dest.write_text(text)
        status = self._status()
        status[name] = {"fetched_at": time.time(), "entries": entries}
        self.status_path.write_text(json.dumps(status, indent=2))
        return {"feed": name, "entries": entries, "ok": True}

    def fetch_all(self) -> list[dict]:
        results = []
        for name in FEED_SOURCES:
            try:
                results.append(self.fetch_feed(name))
            except Exception as exc:  # network down, 403, timeout — recorded, not hidden
                results.append({"feed": name, "ok": False, "error": str(exc)})
        return results
