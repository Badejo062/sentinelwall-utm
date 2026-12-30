"""SentinelWall UTM agent — ties the engines together.

Run modes:
    python -m sentinelwall.agent enroll     enroll this device + exit
    python -m sentinelwall.agent status     print device + engine status
    python -m sentinelwall.agent run        run watcher/sinkhole/monitors
    python -m sentinelwall.agent scan PATH  scan one file now

On the owner's Mac this runs under launchd (installed later, with him
present). Nothing here requires root; the pf apply step stays dry-run
until the on-Mac install step enables it with his admin approval.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from . import __version__
from . import platform as sw_platform
from .config import Config
from .connmon import detect_port_scan
from .dns_sinkhole import SinkholeServer
from .enrollment import enroll
from .feeds import FeedManager
from .hashcheck import HashChecker
from .policy import PolicySet
from .quarantine import Vault
from .ratguard import match_process
from .scanner import FolderWatcher, ScanPipeline
from .store import Store
from .vpn import VpnManager


def build_agent(config: Config):
    store = Store(config.db_path)
    record = enroll(config, store)
    device_id = record["device_id"]
    from .feedkeys import FeedKeys
    feeds = FeedManager(config.feeds_dir,
                        auth_key=FeedKeys(config).get("abusech"))
    policies = PolicySet.load(config.policies_path, device_id)
    blocklist = feeds.load_blocklist()
    blocklist.policy_domains = policies.to_dns_entries()
    vault = Vault(config.vault_dir, store)
    pipeline = ScanPipeline(store, vault,
                            HashChecker(feeds.load_hash_set()),
                            sw_platform.av_engine(), device_id)
    return {
        "config": config, "store": store, "device": record,
        "device_id": device_id, "feeds": feeds, "policies": policies,
        "blocklist": blocklist, "vault": vault, "pipeline": pipeline,
    }


def risk_score(ctx) -> tuple[int, list[str]]:
    """Per-device risk score v1 (plan §5 #5). Formula is published here
    and in the console — computed only from real, current signals."""
    score = 100
    notes: list[str] = []
    clam = sw_platform.av_engine()
    if not clam.available():
        score -= 10
        notes.append("ClamAV not installed yet (−10).")
    feed_rows = ctx["feeds"].feed_status()
    stale = [r for r in feed_rows if r["state"] != "current"]
    if stale:
        score -= 5 * len(stale)
        notes.append(f"{len(stale)} feed(s) not yet fetched (−{5 * len(stale)}).")
    watch = sw_platform.permission_watch()
    if watch.current_grants() is None:
        score -= 10
        notes.append(f"Permission watch unavailable — "
                     f"{watch.UNAVAILABLE_REASON} (−10).")
    open_critical = [a for a in ctx["store"].alerts()
                     if a["severity"] == "critical" and a["status"] == "open"]
    if open_critical:
        score -= 5 * min(len(open_critical), 4)
        notes.append(f"{len(open_critical)} open critical alert(s).")
    if not notes:
        notes.append("All layers reporting; no deductions.")
    return max(score, 0), notes


def maintenance_tick(ctx, now: float | None = None) -> dict:
    """DEC-10 periodic maintenance, called from the run loop:
    the VPN auto-reconnect watchdog, a due scheduled Diagnostics
    run, and the once-a-day risk snapshot that feeds the Weekly
    Report's trend. Every piece is guarded — a maintenance
    failure is printed by the caller and never stops protection —
    and every action goes through the engines' own audit/alert
    paths, so nothing here fabricates a result."""
    now = time.time() if now is None else now
    out: dict = {}
    try:
        out["watchdog"] = VpnManager(ctx["config"],
                                     ctx["store"]).watchdog_tick()
    except Exception as exc:  # maintenance must never stop the agent
        out["watchdog"] = {"attempted": False,
                           "reason": f"watchdog errored: {exc}"}
    try:
        from .reports import DiagnosticsSchedule, \
            run_scheduled_diagnostics

        schedule = DiagnosticsSchedule(ctx["config"])
        if schedule.due(now):
            result = run_scheduled_diagnostics(
                ctx["config"], ctx["store"], now=now)
            out["scheduled_diagnostics"] = {
                "ran": True, "failed": result["failed"]}
        else:
            out["scheduled_diagnostics"] = {"ran": False}
    except Exception as exc:
        out["scheduled_diagnostics"] = {"ran": False,
                                        "reason": f"errored: {exc}"}
    try:
        from .reports import record_risk_snapshot

        score, notes = risk_score(ctx)
        entry = record_risk_snapshot(ctx["config"], score, notes,
                                     now=now)
        out["risk_snapshot"] = {"day": entry["day"],
                                "score": entry["score"]}
    except Exception as exc:
        out["risk_snapshot"] = {"reason": f"errored: {exc}"}
    return out


def connection_tick(ctx) -> None:
    """One connection-monitor pass: RAT relay + known-bad IP + scan."""
    store, device_id = ctx["store"], ctx["device_id"]
    conns = sw_platform.connection_snapshot()
    for conn in conns:
        rat = match_process(conn.process)
        if rat is not None and conn.state == "ESTABLISHED":
            store.alert(
                device_id, "critical", "rat-guard",
                f"{rat.signature} is connected out right now",
                f"{rat.signature} (process {conn.process}) is holding "
                f"an active connection to {conn.remote}. Remote-access "
                "tools connect to a relay server so someone else can "
                "reach this machine. If you did not start a support "
                "session, treat this as hostile.",
                rat.evidence + [f"Connection: {conn.local} -> {conn.remote} "
                                f"({conn.state})"])
    for proc in detect_port_scan(conns):
        store.alert(
            device_id, "high", "ids",
            f"Possible port scan from {proc}",
            f"The process {proc} is touching an unusual number of "
            "different remote addresses at once — the shape of a "
            "network scan.",
            [f"Process {proc} exceeded the distinct-target threshold "
             "in one snapshot."])


def tcc_tick(ctx, baseline: dict) -> dict:
    """Diff permission grants against the baseline; alert on new
    grants. The watch is the platform's (TCC on macOS, ConsentStore
    on Windows — sentinelwall.platform); the alert wording comes
    from the watch module so each platform names its own settings
    screens. (Function name kept from Wave 1: it is the
    permission-watch tick.)"""
    watch = sw_platform.permission_watch()
    current = watch.current_grants()
    if current is None:
        return baseline
    if baseline:
        for service_label, client in watch.diff_grants(baseline, current):
            ctx["store"].alert(
                ctx["device_id"], "critical",
                f"{watch.LABEL.lower()}-watch",
                f"New {service_label} permission: {client}",
                f"{client} just gained {service_label} permission. "
                f"{watch.GRANT_CONTEXT} "
                f"{watch.REVOKE_GUIDANCE}",
                [f"{watch.LABEL} grant appeared: {client} → "
                 f"{service_label}."])
    return current


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    config = Config()
    cmd = argv[0] if argv else "status"

    if cmd == "enroll":
        ctx = build_agent(config)
        print(json.dumps(ctx["device"], indent=2))
        return 0

    if cmd == "status":
        ctx = build_agent(config)
        score, notes = risk_score(ctx)
        print(f"SentinelWall UTM {__version__} — Unified Threat Management")
        print(f"Device: {ctx['device']['hostname']} "
              f"({ctx['device']['os']}) id={ctx['device_id'][:13]}…")
        print(f"Risk score: {score}/100")
        for n in notes:
            print(f"  - {n}")
        print(f"ClamAV: {sw_platform.av_engine().status()}")
        watch = sw_platform.permission_watch()
        print(f"{watch.LABEL} watch: {watch.status()}")
        for row in ctx["feeds"].feed_status():
            when = ("never" if row["last_fetched"] is None else
                    time.strftime("%Y-%m-%d %H:%M",
                                  time.localtime(row["last_fetched"])))
            print(f"Feed {row['name']}: {row['state']} "
                  f"(entries={row['entries']}, last fetch={when})")
        return 0

    if cmd == "scan" and len(argv) == 2:
        ctx = build_agent(config)
        print(json.dumps(ctx["pipeline"].scan_file(Path(argv[1])), indent=2))
        return 0

    if cmd == "update-feeds":
        ctx = build_agent(config)
        for res in ctx["feeds"].fetch_all():
            print(res)
        return 0

    if cmd == "run":
        ctx = build_agent(config)
        # DEC-09: one auto-connect attempt at startup, only when
        # the owner turned it on (off by default). The attempt and
        # its real outcome are audit-logged by the manager; a
        # refusal (administrator rights) leaves the tunnel down
        # and never stops the agent.
        try:
            attempt = VpnManager(config,
                                 ctx["store"]).autoconnect_attempt()
            if attempt.get("attempted"):
                print(f"VPN auto-connect for "
                      f"{attempt.get('config')}: "
                      f"{'connected' if attempt.get('ok') else attempt.get('reason')}")
        except Exception as exc:  # auto-connect must never stop the agent
            print(f"VPN auto-connect attempt errored: {exc}")
        watcher = FolderWatcher(ctx["pipeline"], config.watch_folders)
        sinkhole = SinkholeServer(
            ctx["blocklist"], upstream=config.dns_upstream,
            port=config.dns_port,
            on_query=lambda d, v, s: ctx["store"].dns_log(
                ctx["device_id"], d, v, s))
        sinkhole.start()
        baseline: dict = {}
        last_maintenance = 0.0
        print("SentinelWall agent running. Ctrl-C to stop.")
        try:
            while True:
                watcher.scan_once()
                connection_tick(ctx)
                baseline = tcc_tick(ctx, baseline)
                # DEC-10: maintenance (VPN watchdog, scheduled
                # diagnostics, daily risk snapshot) at most once
                # a minute; each piece self-guards its cadence.
                if time.time() - last_maintenance >= 60:
                    last_maintenance = time.time()
                    maintenance_tick(ctx)
                # Regenerate the firewall artifact (pf anchor on
                # macOS, netsh entries on Windows; dry-run until the
                # on-machine install step enables apply, with admin).
                rules = sw_platform.render_firewall_rules(ctx["policies"])
                anchor = config.data_dir / sw_platform.firewall_artifact_name()
                anchor.write_text(rules)
                sw_platform.firewall_driver().apply(str(anchor), apply=False)
                time.sleep(10)
        except KeyboardInterrupt:
            sinkhole.stop()
        return 0

    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
