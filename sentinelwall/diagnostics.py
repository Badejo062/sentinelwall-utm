"""Diagnostics — "Verify protection" (DEC-09).

One button runs SAFE live checks of every engine on this machine
and reports pass / fail / not-available from REAL results — the
same honesty rule as the rest of the app: a check that cannot run
says so, and a check that ran and found a gap says fail, never a
reassuring guess.

The checks:

- DNS sinkhole: a real UDP round-trip against a sinkhole server
  started for the check on an ephemeral port. A built-in test
  domain (selftest.sentinelwall — not a real domain, answered only
  from an in-memory policy entry) must come back as 0.0.0.0, and an
  ordinary domain must NOT be sinkholed (the check stubs only the
  upstream egress — the verdict and response logic is the real
  code). On a system that blocks loopback UDP sockets outright,
  the same handler path runs in-process and the evidence says so.
- Scanner: the EICAR standard antivirus test file — the
  industry-standard harmless string every AV engine is expected to
  flag — is written to a temporary folder and run through the REAL
  scan pipeline (the hash layer is seeded with EICAR's published
  SHA-256, exactly the way a MalwareBazaar hit works; an installed
  ClamAV would flag it natively too). The pipeline must quarantine
  it; the vault item is then securely deleted. The file checks use
  a THROWAWAY store for alerts/audit so a self-test never plants a
  frightening fake alert in the owner's real alert list — the
  diagnostics run itself is the audit record.
- Quarantine vault: a harmless random-content file is quarantined
  and restored through the real vault, and the restored bytes are
  hash-verified against the original.
- Feeds: freshness from the real fetch state (never-fetched or
  stale feeds are a fail — protection is genuinely reduced).
- Antivirus engine: presence + parsed version, or not-available.
- Permission watch (TCC / ConsentStore): readability of the real
  grants database, or not-available with the platform's reason.
- Firewall: the enforcement panel's live read-back state.
- VPN honesty: the reported tunnel state is re-derived from the
  live interfaces — if the status ever claimed "connected"
  without a fresh handshake, this check FAILS. That is the bug
  this check exists to catch.

The last run's record is stored at <data_dir>/diagnostics.json
(no identifiers, no secrets — states and counts only).
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import struct
import tempfile
import time
import urllib.request
from pathlib import Path

from . import __version__
from . import platform as sw_platform
from .dns_sinkhole import SinkholeServer, make_query
from .enforcement import firewall_state
from .feeds import Blocklist, FeedManager
from .hashcheck import HashChecker, sha256_file
from .quarantine import Vault
from .scanner import ScanPipeline
from .store import Store
from .vpn import HANDSHAKE_FRESH_SECONDS, VpnManager

# The EICAR standard antivirus test file: a harmless 68-byte string
# published by the European Institute for Computer Antivirus
# Research precisely so antivirus pipelines can be proven end to
# end. It is not malware and cannot execute as anything but text.
EICAR_TEXT = (r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-"
              r"ANTIVIRUS-TEST-FILE!$H+H*")
EICAR_SHA256 = ("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aab"
                "f651fd0f")

# Built-in test domain for the sinkhole check. "sentinelwall" is
# not a public TLD, and the check server never forwards, so this
# name can never resolve anywhere real.
TEST_DOMAIN = "selftest.sentinelwall"
CONTROL_DOMAIN = "example.com"

FEED_MAX_AGE_DAYS = 7.0

RECORD_NAME = "diagnostics.json"


def _result(check_id: str, title: str, state: str, detail: str,
            evidence: list[str] | None = None) -> dict:
    return {"id": check_id, "title": title, "state": state,
            "detail": detail, "evidence": evidence or []}


class Diagnostics:
    """Runs the checks against real components. Every dependency
    is injectable so tests can fake engines while the check logic
    itself runs end to end against a real store/sinkhole/vault."""

    def __init__(self, config, store, feeds=None, av=None,
                 watch=None, vpn=None, fw_driver=None,
                 manifest_fetcher=None):
        self.config = config
        self.store = store
        # DEC-10 update check: how the version manifest is read.
        # Injectable so tests never touch the network.
        self._manifest_fetcher = manifest_fetcher
        if feeds is None:
            from .feedkeys import FeedKeys

            feeds = FeedManager(
                config.feeds_dir,
                auth_key=FeedKeys(config).get("abusech"))
        self.feeds = feeds
        self.av = av if av is not None else sw_platform.av_engine()
        self.watch = watch if watch is not None \
            else sw_platform.permission_watch()
        self.vpn = vpn if vpn is not None \
            else VpnManager(config, store)
        self.fw_driver = fw_driver

    # -- individual checks ------------------------------------------------
    @staticmethod
    def _canned_upstream(query: bytes) -> bytes:
        """Stand-in for the internet during the DNS check: answers
        any forwarded query with one real-looking A record. Only
        the network egress is stubbed — the server's verdict logic,
        response building, and socket path all run for real."""
        question = query[12:]
        answer = (b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4)
                  + socket.inet_aton("93.184.216.34"))
        return (query[:2] + b"\x81\x80"
                + struct.pack(">HHHH", 1, 1, 0, 0) + question
                + answer)

    def check_dns(self) -> dict:
        blocklist = Blocklist()
        blocklist.policy_domains.add(TEST_DOMAIN)
        verdicts: list[tuple[str, str, str]] = []
        server = SinkholeServer(
            blocklist, port=0,
            on_query=lambda d, v, s: verdicts.append((d, v, s)))
        transport = "live UDP round-trip on loopback"
        try:
            server.start()
            port = server._sock.getsockname()[1]
            blocked_resp = self._query(port, TEST_DOMAIN)
            control_resp = self._query(port, CONTROL_DOMAIN)
        finally:
            server.stop()
        if blocked_resp is None or control_resp is None:
            # The OS refused the socket itself (some sandboxes and
            # locked-down systems block loopback UDP). The verdict
            # and response logic is then exercised in-process —
            # the same parse → verdict → build path the socket
            # serves — and the evidence says which transport ran,
            # so the result never overclaims.
            transport = ("in-process handler (this system blocks "
                         "loopback UDP sockets)")
            blocked_resp = server.handle_packet(
                make_query(TEST_DOMAIN))
            control_resp = server.handle_packet(
                make_query(CONTROL_DOMAIN),
                upstream_send=self._canned_upstream)
        if blocked_resp is None or control_resp is None:
            return _result(
                "dns", "DNS sinkhole answers a test blocked domain",
                "fail",
                "The sinkhole produced no answer for a test query "
                "over UDP or in-process — the resolver path is "
                "broken on this machine.")
        sinkholed = blocked_resp.endswith(socket.inet_aton("0.0.0.0"))
        control_clean = control_resp.endswith(
            socket.inet_aton("93.184.216.34"))
        verdicts_ok = (TEST_DOMAIN, "blocked") in [
            (d, v) for d, v, _ in verdicts] and \
            (CONTROL_DOMAIN, "allowed") in [
            (d, v) for d, v, _ in verdicts]
        evidence = [
            f"Transport: {transport}",
            f"{TEST_DOMAIN}: "
            f"{'answered 0.0.0.0 (sinkholed)' if sinkholed else 'NOT sinkholed'}",
            f"{CONTROL_DOMAIN}: "
            f"{'forwarded and answered normally (not sinkholed)' if control_clean else 'did not come back with the forwarded answer'}",
        ]
        if sinkholed and control_clean and verdicts_ok:
            return _result(
                "dns", "DNS sinkhole answers a test blocked domain",
                "pass",
                "The sinkhole sinks a blocked domain to 0.0.0.0 "
                "and leaves an ordinary domain alone, proven "
                f"through its real request path ({transport}).",
                evidence)
        return _result(
            "dns", "DNS sinkhole answers a test blocked domain",
            "fail",
            "The sinkhole did not answer the way the agent relies "
            "on — see the evidence lines.", evidence)

    @staticmethod
    def _query(port: int, domain: str) -> bytes | None:
        try:
            with socket.socket(socket.AF_INET,
                               socket.SOCK_DGRAM) as sock:
                sock.settimeout(2.0)
                sock.sendto(make_query(domain), ("127.0.0.1", port))
                resp, _ = sock.recvfrom(4096)
                return resp
        except OSError:
            return None

    def _throwaway_store(self, tmp: Path) -> Store:
        return Store(tmp / "diagnostics-throwaway.db")

    def check_scanner_eicar(self) -> dict:
        tmp = Path(tempfile.mkdtemp(prefix="sw-diag-eicar-"))
        item_id = None
        try:
            target = tmp / "sentinelwall-eicar-test.txt"
            target.write_bytes(EICAR_TEXT.encode("ascii"))
            temp_store = self._throwaway_store(tmp)
            vault = Vault(self.config.vault_dir, temp_store)
            hashes = self.feeds.load_hash_set() | {EICAR_SHA256}
            pipeline = ScanPipeline(temp_store, vault,
                                    HashChecker(hashes), self.av,
                                    device_id="diagnostics")
            result = pipeline.scan_file(target)
            if result["verdict"] != "quarantined":
                return _result(
                    "scanner", "Scanner flags the EICAR test file",
                    "fail",
                    f"The pipeline's verdict on the EICAR test "
                    f"file was {result['verdict']!r}, not "
                    "'quarantined' — the catch path is not working "
                    "end to end.",
                    [f"SHA-256 {result.get('sha256', 'unknown')}",
                     f"ClamAV layer: {result.get('clamav', 'n/a')}"])
            item_id = result["actions"][0].split(":", 1)[1]
            item = vault.get(item_id)
            stored = self.config.vault_dir / item["stored_name"]
            stored_existed = stored.exists()
            vault.secure_delete(item_id, actor="diagnostics")
            cleaned = not stored.exists() \
                and not target.exists()
            if not (stored_existed and cleaned):
                return _result(
                    "scanner", "Scanner flags the EICAR test file",
                    "fail",
                    "The pipeline quarantined the test file, but "
                    "the cleanup verification failed — check the "
                    "vault manually.",
                    [f"Caught by: {item['engine']}",
                     f"Vault item: {item_id}"])
            return _result(
                "scanner", "Scanner flags the EICAR test file",
                "pass",
                "The real pipeline caught the EICAR standard test "
                "file, quarantined it into the vault, and the test "
                "item was securely deleted afterwards. Nothing "
                "test-related is left on disk.",
                [f"Caught by: {item['engine']}",
                 f"SHA-256 {item['sha256']}",
                 "EICAR is a harmless published test string, not "
                 "malware."])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def check_quarantine_roundtrip(self) -> dict:
        tmp = Path(tempfile.mkdtemp(prefix="sw-diag-vault-"))
        try:
            target = tmp / "roundtrip.bin"
            target.write_bytes(os.urandom(256))
            before = sha256_file(target)
            temp_store = self._throwaway_store(tmp)
            vault = Vault(self.config.vault_dir, temp_store)
            item = vault.quarantine(
                target, "diagnostics", "self-test round trip",
                ["Diagnostics check — harmless random content."])
            moved = not target.exists() \
                and vault.get(item["id"]) is not None
            vault.restore(item["id"], actor="diagnostics")
            restored_ok = target.exists() \
                and sha256_file(target) == before
            if moved and restored_ok:
                return _result(
                    "quarantine", "Quarantine vault round-trip",
                    "pass",
                    "A harmless file was moved into the vault, "
                    "recorded in the manifest, restored, and the "
                    "restored bytes hash-match the original.",
                    [f"SHA-256 {before}"])
            return _result(
                "quarantine", "Quarantine vault round-trip", "fail",
                "The vault round-trip did not verify: "
                f"moved={moved}, restored-intact={restored_ok}.")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def check_feeds(self) -> dict:
        rows = self.feeds.feed_status()
        now = time.time()
        problems = []
        evidence = []
        for row in rows:
            if row["state"] != "current":
                problems.append(f"{row['name']} has never been "
                                "fetched")
                evidence.append(f"{row['label']}: not yet fetched")
                continue
            age_days = (now - row["last_fetched"]) / 86400.0
            evidence.append(
                f"{row['label']}: {row['entries']} entries, "
                f"{age_days:.1f} day(s) old")
            if age_days > FEED_MAX_AGE_DAYS:
                problems.append(f"{row['name']} is {age_days:.0f} "
                                "days old")
        if problems:
            return _result(
                "feeds", "Threat feeds are fetched and fresh",
                "fail",
                "Feed gaps reduce real protection: "
                + "; ".join(problems) + ". Fetch from the Feeds "
                "page (the abuse.ch feeds need the owner's free "
                "Auth-Key, set on the Settings page).", evidence)
        return _result(
            "feeds", "Threat feeds are fetched and fresh", "pass",
            "Every feed has been fetched and is within "
            f"{FEED_MAX_AGE_DAYS:.0f} days old.", evidence)

    def check_av(self) -> dict:
        if not self.av.available():
            return _result(
                "antivirus", "Antivirus engine present", 
                "not-available",
                self.av.status()
                + ". The hash and structure layers still run; "
                "installing the engine is an owner step.")
        version = self.av.version()
        if version is None:
            return _result(
                "antivirus", "Antivirus engine present", "fail",
                "The engine binary is present but its version "
                "output could not be parsed — the engine may be "
                "broken.")
        sig = self.av.signature_status()
        evidence = [
            f"ClamAV {version['engine']}, signature database "
            f"{version['database']} ({version['database_date']})",
            f"Signature files: {sig['state']}"
            + (f", freshest {sig['freshest_age_days']:.1f} day(s) "
               "old" if sig["freshest_age_days"] is not None
               else "")]
        return _result(
            "antivirus", "Antivirus engine present", "pass",
            "The signature engine is installed and reporting a "
            "real version.", evidence)

    def check_permission_watch(self) -> dict:
        grants = self.watch.current_grants()
        if grants is None:
            return _result(
                "permission-watch",
                f"Permission watch ({self.watch.LABEL}) can read "
                "grants", "not-available",
                f"Unavailable — {self.watch.UNAVAILABLE_REASON}. "
                + self.watch.status())
        total = sum(len(v) for v in grants.values())
        return _result(
            "permission-watch",
            f"Permission watch ({self.watch.LABEL}) can read "
            "grants", "pass",
            "The grants database is readable, so new screen / "
            "camera / microphone grants will be seen and alerted.",
            [f"{total} sensitive grant(s) currently on record"])

    def check_firewall(self) -> dict:
        state = firewall_state(self.fw_driver)
        if state["state"] == "applied":
            return _result("firewall", "Firewall rules loaded",
                           "pass", state["detail"])
        if state["state"] == "not applied":
            return _result(
                "firewall", "Firewall rules loaded", "fail",
                state["detail"]
                + " Generating rules is not enforcement — load "
                "them with the admin step on the Enforcement "
                "page.")
        return _result("firewall", "Firewall rules loaded",
                       "not-available", state["detail"])

    def check_vpn_honesty(self) -> dict:
        status = self.vpn.status()
        fresh = any(
            peer.get("handshake_age_seconds") is not None
            and peer["handshake_age_seconds"]
            <= HANDSHAKE_FRESH_SECONDS
            for iface in status["interfaces"]
            for peer in iface.get("peers", []))
        if status["state"] == "connected" and not fresh:
            return _result(
                "vpn", "VPN status is honest", "fail",
                "The VPN status claimed 'connected' but no live "
                "interface has a fresh handshake — an overclaim. "
                "This is exactly what this check exists to catch.")
        if status["state"] == "not installed":
            return _result(
                "vpn", "VPN status is honest", "not-available",
                status["detail"])
        if status["state"] == "connected":
            return _result(
                "vpn", "VPN status is honest", "pass",
                "The tunnel is reported connected AND a fresh "
                "handshake (≤ "
                f"{HANDSHAKE_FRESH_SECONDS} seconds old) proves "
                "it.", [status["detail"]])
        return _result(
            "vpn", "VPN status is honest", "pass",
            "The reported state matches the live interfaces — "
            f"currently: {status['state']}. A disconnected or "
            "idle tunnel reported as such is a healthy, honest "
            "result.", [status["detail"]])

    # -- DEC-10 checks ------------------------------------------------------
    def check_dns_leak(self) -> dict:
        """DNS-leak check: are this machine's DNS queries actually
        going through the local sinkhole? Reads the REAL resolver
        state via the enforcement panel's read-back (the same one
        the owner sees): if the system resolver does not point at
        127.0.0.1, queries bypass the sinkhole and filtering —
        that is a leak, reported as a fail with the resolver that
        was found. If the read-back itself is unavailable on this
        platform, the check says not-available; it never infers
        protection from the sinkhole merely existing."""
        from .enforcement import dns_state

        state = dns_state()
        if state["state"] == "pointed at sinkhole":
            return _result(
                "dns-leak", "DNS queries use the local sinkhole",
                "pass",
                "The system resolver points at 127.0.0.1, so "
                "queries pass through the sinkhole and its "
                "blocklists before leaving this machine.",
                [state["detail"]])
        if state["state"] == "not pointed at sinkhole":
            return _result(
                "dns-leak", "DNS queries use the local sinkhole",
                "fail",
                "The system resolver does NOT point at the "
                "local sinkhole, so DNS queries bypass "
                "SentinelWall's filtering entirely — a DNS leak. "
                "The Enforcement page shows the admin step that "
                "points DNS at 127.0.0.1.",
                [state["detail"]])
        return _result(
            "dns-leak", "DNS queries use the local sinkhole",
            "not-available",
            "The resolver configuration could not be read back "
            "on this machine, so the leak check cannot verify "
            "where queries go: " + state["detail"])

    def _fetch_manifest(self) -> dict | None:
        """Read the version manifest: the repo's local
        version.json first (it ships with the app), then the
        remote manifest URL it names — only when reachable. None
        when neither can be read (offline, no manifest shipped):
        the check then reports 'cannot check', never 'up to
        date'."""
        if self._manifest_fetcher is not None:
            return self._manifest_fetcher()
        # The manifest ships INSIDE the package
        # (sentinelwall/version.json) so every staged/installed
        # copy carries it; the repo-root copy is a dev fallback.
        here = Path(__file__).resolve().parent
        manifest = None
        for candidate in (here / "version.json",
                          here.parent / "version.json"):
            try:
                manifest = json.loads(candidate.read_text())
                break
            except (OSError, json.JSONDecodeError):
                continue
        url = (manifest or {}).get("manifest_url") or ""
        if url.startswith(("https://", "http://")):
            try:
                with urllib.request.urlopen(url, timeout=5) as resp:
                    remote = json.loads(resp.read().decode("utf-8"))
                if isinstance(remote, dict) \
                        and remote.get("version"):
                    return remote
            except Exception:
                pass  # offline / unreachable — local (if any) stands
        return manifest

    def check_update(self) -> dict:
        """Update check: the running version against the newest
        version the manifest knows about. Three honest outcomes:
        up to date (manifest read, versions equal), update
        available (manifest names a newer one), or cannot check
        (no manifest could be read — offline is a state, not a
        pass)."""
        manifest = self._fetch_manifest()
        if not manifest or not manifest.get("version"):
            return _result(
                "update", "Update check", "not-available",
                "No version manifest could be read (the shipped "
                "manifest is missing and the remote one is "
                "unreachable — this machine may be offline), so "
                "SentinelWall cannot say whether an update "
                "exists. It does not guess 'up to date'.",
                [f"Running version: {__version__}"])
        latest = str(manifest["version"])
        if latest == __version__:
            return _result(
                "update", "Update check", "pass",
                f"Running {__version__}; the manifest's newest "
                "version is the same. (The manifest is only as "
                "current as its source — see the evidence.)",
                [f"Running: {__version__}",
                 f"Manifest: {latest} "
                 f"({manifest.get('channel', 'unspecified channel')})"])
        return _result(
            "update", "Update check", "fail",
            f"An update exists: the manifest names {latest}, "
            f"this machine runs {__version__}. Updating is an "
            "owner step (install the new package); nothing was "
            "downloaded or installed by this check.",
            [f"Running: {__version__}", f"Manifest: {latest}"])

    # -- runner -------------------------------------------------------------
    CHECKS = {"check_dns": "dns",
              "check_scanner_eicar": "scanner",
              "check_quarantine_roundtrip": "quarantine",
              "check_feeds": "feeds",
              "check_av": "antivirus",
              "check_permission_watch": "permission-watch",
              "check_firewall": "firewall",
              "check_vpn_honesty": "vpn",
              "check_dns_leak": "dns-leak",
              "check_update": "update"}

    def run_all(self) -> dict:
        results = []
        for name, check_id in self.CHECKS.items():
            try:
                results.append(getattr(self, name)())
            except Exception as exc:  # a broken check is a result
                results.append(_result(
                    check_id, name, "fail",
                    f"The check itself errored: {exc!r}. That is "
                    "reported, not hidden — the engine it tests "
                    "could not be verified."))
        counts = {"pass": 0, "fail": 0, "not-available": 0}
        for r in results:
            counts[r["state"]] = counts.get(r["state"], 0) + 1
        record = {"ran_at": time.time(), "results": results,
                  "summary": counts,
                  "plain_summary": self._plain_summary(counts,
                                                       results)}
        path = Path(self.config.data_dir) / RECORD_NAME
        path.write_text(json.dumps(record, indent=2))
        self.store.audit("diagnostics", "diagnostics_run",
                         dict(counts))
        return record

    @staticmethod
    def _plain_summary(counts: dict, results: list[dict]) -> str:
        total = sum(counts.values())
        parts = [f"{counts['pass']} of {total} checks passed"]
        failed = [r["title"] for r in results
                  if r["state"] == "fail"]
        missing = [r["title"] for r in results
                   if r["state"] == "not-available"]
        if failed:
            parts.append("failed: " + "; ".join(failed))
        if missing:
            parts.append("not available on this machine: "
                         + "; ".join(missing))
        if not failed and not missing:
            parts.append("every engine that can run here was "
                         "proven against a live check")
        return ". ".join(parts) + "."


def run_diagnostics(config, store, **injected) -> dict:
    """Run every check and persist the record. Used by the
    console's Diagnostics page."""
    return Diagnostics(config, store, **injected).run_all()


def last_run(config) -> dict | None:
    """The stored record of the most recent run, or None."""
    path = Path(config.data_dir) / RECORD_NAME
    if not path.exists():
        return None
    try:
        record = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    return record if isinstance(record, dict) \
        and "results" in record else None
