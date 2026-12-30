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

# A feed download larger than this is not a feed — it is a bad
# mirror or an attack on the downloader. Refused before anything
# is parsed or written (DEC-09 hardening).
MAX_FEED_BYTES = 64 * 1024 * 1024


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


MALWAREBAZAAR_EXPORT_URL = "https://bazaar.abuse.ch/export/txt/sha256/recent/"


class FeedManager:
    def __init__(self, feeds_dir: Path, auth_key: str | None = None,
                 opener=None):
        self.feeds_dir = Path(feeds_dir)
        self.feeds_dir.mkdir(parents=True, exist_ok=True)
        self.status_path = self.feeds_dir / "feed-status.json"
        # abuse.ch Auth-Key (Stage 2): sent ONLY as the Auth-Key header
        # to abuse.ch endpoints. Never logged, never in a URL.
        self.auth_key = auth_key
        self._opener = opener or urllib.request.urlopen

    # -- status ----------------------------------------------------------
    def _status(self) -> dict:
        """Read the status file. A corrupt status file used to
        raise out of every caller — including the console's page
        renderers and feed_status() — so one damaged JSON file
        took the Feeds page down. Now it reads as 'nothing
        fetched yet', which is the honest fallback (DEC-09)."""
        if not self.status_path.exists():
            return {}
        try:
            data = json.loads(self.status_path.read_text())
        except (OSError, json.JSONDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def _save_status(self, status: dict) -> None:
        # Atomic replace, so a crash mid-write cannot leave the
        # torn file the guard above then has to forgive.
        tmp = self.status_path.with_name(
            self.status_path.name + ".tmp")
        tmp.write_text(json.dumps(status, indent=2))
        tmp.replace(self.status_path)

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
    def _get(self, url: str, timeout: int, abuse_ch: bool = False) -> str:
        headers = {"User-Agent": "SentinelWallUTM/0.1"}
        if abuse_ch and self.auth_key:
            headers["Auth-Key"] = self.auth_key
        req = urllib.request.Request(url, headers=headers)
        with self._opener(req, timeout=timeout) as resp:
            raw = resp.read(MAX_FEED_BYTES + 1)
        if len(raw) > MAX_FEED_BYTES:
            raise ValueError(
                f"Feed download exceeded {MAX_FEED_BYTES} bytes — "
                "refused before parsing; the stored copy is "
                "untouched.")
        return raw.decode("utf-8", errors="replace")

    def fetch_feed(self, name: str, timeout: int = 30) -> dict:
        """Fetch one feed. Returns a result dict; on failure the feed's
        status stays whatever it honestly was before. A download that
        parses to ZERO entries (an error page served with HTTP 200, a
        format change) is refused the same way fetch_hash_set already
        refused it: storing it would silently empty the blocklist
        while the status claimed a fresh fetch (DEC-09)."""
        meta = FEED_SOURCES[name]
        text = self._get(meta["url"], timeout,
                         abuse_ch="abuse.ch" in meta["url"])
        if meta["format"] == "hosts":
            entries = len(parse_hosts(text))
            dest = self.feeds_dir / "stevenblack.hosts"
        else:
            domains, urls = parse_urlhaus_csv(text)
            entries = len(urls)
            dest = self.feeds_dir / "urlhaus.csv"
        if entries == 0:
            raise ValueError(
                "the download parsed to zero entries — an error "
                "page or a format change; the stored copy is "
                "untouched")
        dest.write_text(text)
        status = self._status()
        status[name] = {"fetched_at": time.time(), "entries": entries}
        self._save_status(status)
        return {"feed": name, "entries": entries, "ok": True}

    def fetch_hash_set(self, timeout: int = 30) -> dict:
        """Fetch the MalwareBazaar recent SHA-256 export. abuse.ch
        requires the owner's Auth-Key for this endpoint; without one
        the result says so instead of failing mysteriously."""
        if not self.auth_key:
            return {"feed": "malwarebazaar_hashes", "ok": False,
                    "error": "needs the owner's abuse.ch Auth-Key "
                             "(Settings page) — the export is not "
                             "public anymore"}
        text = self._get(MALWAREBAZAAR_EXPORT_URL, timeout, abuse_ch=True)
        entries = len(parse_hash_set(text))
        if entries == 0:
            return {"feed": "malwarebazaar_hashes", "ok": False,
                    "error": "the export returned no hashes — the key "
                             "may be invalid or the export format "
                             "changed; nothing was stored"}
        dest = self.feeds_dir / "malwarebazaar_hashes.txt"
        dest.write_text(text)
        status = self._status()
        status["malwarebazaar_hashes"] = {"fetched_at": time.time(),
                                          "entries": entries}
        self._save_status(status)
        return {"feed": "malwarebazaar_hashes", "entries": entries,
                "ok": True}

    def fetch_all(self) -> list[dict]:
        results = []
        for name in FEED_SOURCES:
            try:
                results.append(self.fetch_feed(name))
            except Exception as exc:  # network down, 403, timeout — recorded, not hidden
                results.append({"feed": name, "ok": False, "error": str(exc)})
        try:
            results.append(self.fetch_hash_set())
        except Exception as exc:
            results.append({"feed": "malwarebazaar_hashes", "ok": False,
                            "error": str(exc)})
        return results
