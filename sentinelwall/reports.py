"""Scheduled diagnostics + the Weekly Security Report (DEC-10).

Benchmark consoles (Zyxel SecuReporter, FortiAnalyzer) schedule
recurring reports and compare the week against the one before.
DEC-10 builds the same discipline from SentinelWall's OWN store:

- Risk snapshots: the agent records one risk-score snapshot per
  day into <data_dir>/risk-history.json, so the score trend in the
  report is REAL history from the day recording starts — never
  back-filled, never reconstructed. Before the first snapshot
  exists, the report says the trend starts now.
- Diagnostics schedule: the owner picks daily or weekly automatic
  Diagnostics runs (diagnostics-schedule.json). The agent checks
  due-ness each minute; a due run executes the real Diagnostics
  suite and any failing check raises ONE alert naming the failed
  checks (deduplicated while an identical alert is still open).
- Weekly report: generated ONLY from store rows — alerts by
  severity and engine, DNS verdict counts, quarantine actions from
  the audit log, VPN state from the live interfaces, diagnostics
  history, and the recorded risk snapshots. Every number in the
  Markdown export traces to a query in this module.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

RISK_HISTORY_FILENAME = "risk-history.json"
SCHEDULE_FILENAME = "diagnostics-schedule.json"
WEEK_SECONDS = 7 * 86400
DAY_SECONDS = 86400


# ---------------------------------------------------------------------------
# Risk-score snapshots
# ---------------------------------------------------------------------------

def _history_path(config) -> Path:
    return Path(config.data_dir) / RISK_HISTORY_FILENAME


def load_risk_history(config) -> list[dict]:
    path = _history_path(config)
    if path.exists():
        try:
            data = json.loads(path.read_text())
            if isinstance(data, list):
                return [r for r in data if isinstance(r, dict)
                        and "score" in r and "ts" in r]
        except (OSError, json.JSONDecodeError):
            pass
    return []


def record_risk_snapshot(config, score: int, notes: list[str],
                         now: float | None = None) -> dict:
    """Append today's snapshot (one per local calendar day; a
    second call the same day updates that day's entry — the score
    at last recording wins, and the entry says how many recordings
    fed it). Returns the entry written."""
    now = time.time() if now is None else now
    day = time.strftime("%Y-%m-%d", time.localtime(now))
    history = load_risk_history(config)
    entry = next((r for r in history if r.get("day") == day), None)
    if entry is None:
        entry = {"day": day, "ts": now, "score": int(score),
                 "notes": list(notes), "recordings": 1}
        history.append(entry)
    else:
        entry.update({"ts": now, "score": int(score),
                      "notes": list(notes),
                      "recordings": int(entry.get("recordings", 1)) + 1})
    history.sort(key=lambda r: r["ts"])
    path = _history_path(config)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(history, indent=2))
    os.replace(tmp, path)
    return entry


# ---------------------------------------------------------------------------
# Diagnostics schedule
# ---------------------------------------------------------------------------

class DiagnosticsSchedule:
    """Owner-set automatic Diagnostics cadence.

    {enabled, cadence: 'daily'|'weekly', last_run: float|None}
    Due when enabled and (never run, or the cadence interval has
    elapsed since the last SCHEDULED run — manual runs from the
    Diagnostics page do not reset the schedule, so the automation
    cannot be starved by button presses)."""

    CADENCES = ("daily", "weekly")

    def __init__(self, config):
        self.path = Path(config.data_dir) / SCHEDULE_FILENAME

    def load(self) -> dict:
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text())
                cadence = data.get("cadence", "weekly")
                return {"enabled": bool(data.get("enabled", False)),
                        "cadence": cadence if cadence in self.CADENCES
                        else "weekly",
                        "last_run": data.get("last_run")}
            except (OSError, json.JSONDecodeError):
                pass
        return {"enabled": False, "cadence": "weekly",
                "last_run": None}

    def save(self, enabled: bool, cadence: str) -> dict:
        if cadence not in self.CADENCES:
            raise ValueError("Cadence must be 'daily' or 'weekly'.")
        data = self.load()
        data.update({"enabled": bool(enabled), "cadence": cadence})
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2))
        os.replace(tmp, self.path)
        return self.load()

    def due(self, now: float | None = None) -> bool:
        data = self.load()
        if not data["enabled"]:
            return False
        if data["last_run"] is None:
            return True
        interval = DAY_SECONDS if data["cadence"] == "daily" \
            else WEEK_SECONDS
        return (time.time() if now is None else now) \
            - float(data["last_run"]) >= interval

    def mark_run(self, now: float | None = None) -> dict:
        data = self.load()
        data["last_run"] = time.time() if now is None else now
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2))
        os.replace(tmp, self.path)
        return self.load()


def run_scheduled_diagnostics(config, store, now: float | None = None,
                              diagnostics=None) -> dict:
    """Execute one scheduled run: the real Diagnostics suite, then
    ONE alert if any check failed (deduplicated against an open
    alert with the same title). Returns the record + alert info."""
    from .diagnostics import Diagnostics

    record = (diagnostics or Diagnostics(config, store)).run_all()
    schedule = DiagnosticsSchedule(config)
    schedule.mark_run(now)
    failed = [r["title"] for r in record["results"]
              if r["state"] == "fail"]
    alert_id = None
    if failed:
        title = ("Scheduled diagnostics found failing checks: "
                 + "; ".join(failed))
        open_titles = {a["title"] for a in store.alerts()
                       if a["status"] == "open"}
        if title not in open_titles:
            device_id = ""
            try:
                device = json.loads(
                    Path(config.device_path).read_text())
                device_id = device.get("device_id", "")
            except (OSError, json.JSONDecodeError):
                pass
            alert_id = store.alert(
                device_id, "high", "diagnostics", title,
                "An automatic Diagnostics run (your schedule on "
                "the Weekly Report page) finished with failing "
                "checks. Open Diagnostics to see each check's "
                "evidence and what to do about it.",
                [f"Failed: {t}" for t in failed]
                + [record["plain_summary"]])
    store.audit("diagnostics", "diagnostics_scheduled_run",
                {"failed": len(failed),
                 "alert_raised": alert_id is not None})
    return {"record": record, "alert_id": alert_id,
            "failed": failed}


# ---------------------------------------------------------------------------
# Weekly report — real store data only
# ---------------------------------------------------------------------------

def _count_by(rows: list[dict], key: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for row in rows:
        value = str(row.get(key) or "unknown")
        out[value] = out.get(value, 0) + 1
    return dict(sorted(out.items(), key=lambda kv: (-kv[1], kv[0])))


def build_weekly_report(config, store, now: float | None = None,
                        vpn=None) -> dict:
    """The last 7 days vs the 7 before, from store rows only.
    VPN state is read live from the interfaces at build time —
    reported as the state NOW, never as a claim about the week."""
    now = time.time() if now is None else now
    week_start = now - WEEK_SECONDS
    prior_start = now - 2 * WEEK_SECONDS

    alerts = store.alerts(limit=10000)
    week_alerts = [a for a in alerts if a["ts"] >= week_start]
    prior_alerts = [a for a in alerts
                    if prior_start <= a["ts"] < week_start]

    dns = store.dns_entries(limit=100000)
    week_dns = [e for e in dns if e["ts"] >= week_start]
    prior_dns = [e for e in dns if prior_start <= e["ts"] < week_start]

    audit = store.audit_log(limit=10000)
    quarantine_actions = [
        a for a in audit
        if a["ts"] >= week_start
        and str(a.get("action", "")).startswith("quarantine")]
    vault_actions = _count_by(quarantine_actions, "action")

    if vpn is None:
        from .vpn import VpnManager

        vpn = VpnManager(config, store)
    vpn_status = vpn.status()

    history = load_risk_history(config)
    week_scores = [r for r in history if r["ts"] >= week_start]

    diag = None
    try:
        from .diagnostics import last_run

        diag = last_run(config)
    except Exception:
        diag = None

    return {
        "generated_at": now,
        "window_days": 7,
        "alerts": {
            "total": len(week_alerts),
            "prior_total": len(prior_alerts),
            "by_severity": _count_by(week_alerts, "severity"),
            "by_engine": _count_by(week_alerts, "engine"),
            "open": sum(1 for a in week_alerts
                        if a["status"] == "open"),
        },
        "dns": {
            "total": len(week_dns),
            "prior_total": len(prior_dns),
            "by_verdict": _count_by(week_dns, "verdict"),
            "blocked": sum(1 for e in week_dns
                           if e["verdict"] == "blocked"),
            "top_blocked": _count_by(
                [e for e in week_dns if e["verdict"] == "blocked"],
                "domain"),
        },
        "quarantine": {"actions": vault_actions,
                       "total": len(quarantine_actions)},
        "vpn": {"state": vpn_status["state"],
                "detail": vpn_status["detail"]},
        "risk_history": week_scores,
        "risk_history_total_days": len(history),
        "diagnostics": ({"ran_at": diag["ran_at"],
                         "summary": diag["summary"],
                         "plain_summary": diag["plain_summary"]}
                        if diag else None),
    }


def _delta(current: int, prior: int) -> str:
    if current == prior:
        return "same as the week before"
    if prior == 0:
        return "no activity recorded the week before"
    diff = current - prior
    return (f"{diff:+d} vs the week before ({prior})")


def render_weekly_markdown(report: dict, device: dict | None = None) -> str:
    """Markdown export. Device identifiers are masked (DEC-07) —
    the export names the machine by hostname only."""
    from .masking import mask_device_id

    lines = [
        "# SentinelWall UTM — Weekly Security Report",
        "",
        "Unified Threat Management",
        "",
        f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(report['generated_at']))} "
        f"· Window: the last {report['window_days']} days",
    ]
    if device:
        lines.append(
            f"Device: {device.get('hostname', 'this machine')} "
            f"(device ID {mask_device_id(device.get('device_id', ''))}, "
            "masked per DEC-07)")
    a = report["alerts"]
    lines += [
        "",
        "## Alerts",
        "",
        f"- Total this week: **{a['total']}** "
        f"({_delta(a['total'], a['prior_total'])}); "
        f"{a['open']} still open.",
    ]
    for label, counts in (("By severity", a["by_severity"]),
                          ("By engine", a["by_engine"])):
        if counts:
            lines.append(f"- {label}: " + ", ".join(
                f"{k} {v}" for k, v in counts.items()))
        else:
            lines.append(f"- {label}: none recorded this week.")
    d = report["dns"]
    lines += [
        "",
        "## DNS filtering",
        "",
        f"- Queries logged: **{d['total']}** "
        f"({_delta(d['total'], d['prior_total'])}); "
        f"blocked: **{d['blocked']}**.",
    ]
    if d["top_blocked"]:
        top = list(d["top_blocked"].items())[:10]
        lines.append("- Most-blocked domains: " + ", ".join(
            f"{dom} ({n})" for dom, n in top))
    q = report["quarantine"]
    lines += [
        "",
        "## Quarantine vault",
        "",
        f"- Actions this week: **{q['total']}**"
        + (": " + ", ".join(f"{k} {v}" for k, v in q["actions"].items())
           if q["actions"] else " — the vault was not touched."),
        "",
        "## VPN",
        "",
        f"- State at report time: **{report['vpn']['state']}** — "
        f"{report['vpn']['detail']}",
    ]
    lines += ["", "## Risk score trend", ""]
    if report["risk_history"]:
        for entry in report["risk_history"]:
            lines.append(f"- {entry['day']}: {entry['score']}/100")
        lines.append(
            f"- Snapshots are recorded once a day by the agent "
            f"({report['risk_history_total_days']} day(s) on record "
            "in total). Days before recording started have no "
            "score — the trend is never back-filled.")
    else:
        lines.append(
            "- No snapshots recorded yet. Recording starts with "
            "DEC-10: the agent saves one snapshot per day from "
            "now on, and this section fills in as real days pass.")
    lines += ["", "## Diagnostics", ""]
    if report["diagnostics"]:
        diag = report["diagnostics"]
        lines.append(
            f"- Last run {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(diag['ran_at']))}: "
            f"{diag['plain_summary']}")
    else:
        lines.append("- No Diagnostics run recorded yet.")
    lines += [
        "",
        "---",
        "Every figure in this report is computed from this "
        "device's own store at generation time. Nothing is "
        "estimated, sampled, or carried over from another device.",
        "",
    ]
    return "\n".join(lines)
