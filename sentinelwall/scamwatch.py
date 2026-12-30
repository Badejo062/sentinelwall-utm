"""Scam defenses (Wave 4): typosquat watch + newly-registered-domain
signals. Both are warn-first: a lookalike name or a young domain is
a SIGNAL to slow down, never by itself a verdict or a block.

- Typosquat watch: the owner lists domains they care about (their
  bank, their email provider). SentinelWall compares domains it
  sees — in the DNS log, or a sender domain — against the list:
  small edit distance, homoglyph swaps (0 for o, 1 for l, rn for m),
  the brand appearing as someone else's subdomain, or the same name
  under a different TLD.
- Newly-registered domains: RDAP (the registration-data protocol)
  gives a domain's real registration date. Lookups are cached in
  the data directory so each domain is asked about once in a while,
  and the answer is reported as an age — "registered 6 days ago" —
  with the warn-first framing attached.
"""

from __future__ import annotations

import json
import time
import urllib.request
from pathlib import Path

WATCH_FILENAME = "scamwatch.json"
RDAP_CACHE_FILENAME = "rdap-cache.json"
NEW_DOMAIN_DAYS = 30
RECENT_DOMAIN_DAYS = 90

_HOMOGLYPHS = {"0": "o", "1": "l", "3": "e", "5": "s", "7": "t",
               "@": "a", "$": "s"}


def _normalize(name: str) -> str:
    out = []
    i = 0
    name = name.lower()
    while i < len(name):
        if name[i:i + 2] == "rn":
            out.append("m")
            i += 2
        elif name[i:i + 2] == "vv":
            out.append("w")
            i += 2
        else:
            out.append(_HOMOGLYPHS.get(name[i], name[i]))
            i += 1
    return "".join(out)


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1,
                               current[j - 1] + 1,
                               previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def _sld(domain: str) -> str:
    """Second-level label: 'login.paypal.com' -> 'paypal'."""
    parts = domain.lower().rstrip(".").split(".")
    return parts[-2] if len(parts) >= 2 else parts[0]


def _registered_domain(domain: str) -> str:
    parts = domain.lower().rstrip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain.lower()


def lookalike_reasons(candidate: str, watched: str) -> list[str]:
    """Why `candidate` resembles `watched` — empty list when it does
    not (including when it IS the watched domain or its subdomain,
    which are legitimate)."""
    candidate = candidate.lower().rstrip(".")
    watched = watched.lower().rstrip(".")
    if candidate == watched or candidate.endswith("." + watched):
        return []
    reasons: list[str] = []
    cand_sld, watch_sld = _sld(candidate), _sld(watched)
    cand_labels = candidate.split(".")
    watch_labels = watched.split(".")
    if len(cand_labels) > len(watch_labels) and \
            cand_labels[:len(watch_labels)] == watch_labels:
        reasons.append(f"{watched} appears as a subdomain of "
                       f"{candidate} — the real owner is "
                       f"{_registered_domain(candidate)}")
    elif watch_sld in cand_labels and cand_sld != watch_sld and \
            _registered_domain(candidate) != watched:
        reasons.append(f"the watched brand {watch_sld} appears as a "
                       f"subdomain label of "
                       f"{_registered_domain(candidate)}")
    # Brands embedded in a hyphenated label: paypa1-secure.example.
    for token in cand_sld.split("-"):
        if token and token != cand_sld and token != watch_sld:
            if _normalize(token) == _normalize(watch_sld) or \
                    (len(watch_sld) >= 4 and
                     0 < levenshtein(token, watch_sld) <= 1):
                reasons.append(f"the label {cand_sld} embeds a "
                               f"lookalike of {watch_sld}")
                break
    if _normalize(cand_sld) == _normalize(watch_sld) and \
            cand_sld != watch_sld:
        reasons.append("the name matches after homoglyph swaps "
                       "(0/o, 1/l, rn/m style tricks)")
    distance = levenshtein(cand_sld, watch_sld)
    if cand_sld != watch_sld and 0 < distance <= 2 and \
            len(watch_sld) >= 4:
        reasons.append(f"edit distance {distance} from {watch_sld} "
                       "(a letter changed, added, or dropped)")
    if cand_sld == watch_sld and \
            _registered_domain(candidate) != watched:
        reasons.append(f"same name under a different TLD "
                       f"({candidate} vs {watched})")
    return reasons


class ScamWatch:
    """The owner's watched-domain list (local JSON in the data dir)."""

    def __init__(self, config):
        self.path = Path(config.data_dir) / WATCH_FILENAME
        self.cache_path = Path(config.data_dir) / RDAP_CACHE_FILENAME

    def watched(self) -> list[str]:
        if self.path.exists():
            try:
                return list(json.loads(self.path.read_text())
                            .get("watched", []))
            except (OSError, json.JSONDecodeError):
                return []
        return []

    def _save(self, domains: list[str]) -> None:
        self.path.write_text(json.dumps({"watched": domains}, indent=2))

    def add(self, domain: str) -> list[str]:
        domain = domain.lower().strip().rstrip(".")
        if "." not in domain:
            raise ValueError("Enter a full domain, for example "
                             "paypal.com.")
        domains = self.watched()
        if domain not in domains:
            domains.append(domain)
            self._save(domains)
        return domains

    def remove(self, domain: str) -> list[str]:
        domains = [d for d in self.watched()
                   if d != domain.lower().strip()]
        self._save(domains)
        return domains

    def scan_domains(self, domains) -> list[dict]:
        """Lookalike findings for an iterable of seen domains."""
        findings = []
        for domain in domains:
            for watched in self.watched():
                reasons = lookalike_reasons(domain, watched)
                if reasons:
                    findings.append({"domain": domain,
                                     "watched": watched,
                                     "reasons": reasons})
        return findings

    # -- RDAP (newly-registered-domain signal) -------------------------
    def _cache(self) -> dict:
        if self.cache_path.exists():
            try:
                return json.loads(self.cache_path.read_text())
            except (OSError, json.JSONDecodeError):
                return {}
        return {}

    def rdap_signal(self, domain: str, fetcher=None,
                    max_age_seconds: int = 7 * 86400) -> dict:
        """Registration-age signal for a domain, cached. Warn-first:
        the result is an age and a framing, never a block decision."""
        domain = _registered_domain(domain)
        cache = self._cache()
        entry = cache.get(domain)
        now = time.time()
        if entry and now - entry.get("fetched_at", 0) < max_age_seconds:
            return self._signal(domain, entry.get("registered_at"),
                                cached=True)
        fetcher = fetcher or _default_rdap_fetch
        registered_at = fetcher(domain)
        cache[domain] = {"registered_at": registered_at,
                         "fetched_at": now}
        self.cache_path.write_text(json.dumps(cache, indent=2))
        return self._signal(domain, registered_at, cached=False)

    @staticmethod
    def _signal(domain: str, registered_at: float | None,
                cached: bool) -> dict:
        if registered_at is None:
            return {"domain": domain, "registered_at": None,
                    "age_days": None, "cached": cached,
                    "signal": "registration date unknown — the RDAP "
                              "record gave no date, so no age claim "
                              "is made"}
        age_days = (time.time() - registered_at) / 86400.0
        if age_days < NEW_DOMAIN_DAYS:
            framing = ("NEWLY REGISTERED — treat with extra care: "
                       "scam sites are often days old. Age is a "
                       "signal to slow down, not proof of a scam.")
        elif age_days < RECENT_DOMAIN_DAYS:
            framing = ("recently registered — worth a second look "
                       "if this domain is asking for trust")
        else:
            framing = "established registration age"
        return {"domain": domain, "registered_at": registered_at,
                "age_days": round(age_days, 1), "cached": cached,
                "signal": framing}


def _default_rdap_fetch(domain: str) -> float | None:
    """Real RDAP lookup via rdap.org (which redirects to the right
    registry). Returns the registration epoch, or None."""
    from datetime import datetime
    req = urllib.request.Request(
        f"https://rdap.org/domain/{domain}",
        headers={"User-Agent": "SentinelWallUTM/0.1",
                 "Accept": "application/rdap+json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:  # network down, no RDAP for this TLD — honest None
        return None
    for event in data.get("events", []):
        if event.get("eventAction") in ("registration", "registered"):
            try:
                return datetime.fromisoformat(
                    event["eventDate"].replace("Z", "+00:00")
                ).timestamp()
            except (KeyError, ValueError):
                return None
    return None
