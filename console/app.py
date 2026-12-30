#!/usr/bin/env python3
"""SentinelWall UTM — local console.

Unified Threat Management

Runs on localhost only (Wave 1 design: zero hosting cost, zero attack
surface, works offline). Standard library only.

    python3 console/app.py [--port 8787]

Pages: First-run sign-in (until the owner signs in once) · Dashboard
(device card + risk score) · Alerts · Quarantine (Restore / Delete) ·
Policies · Feeds · DNS log.

Owner document standard: rendered/print views use Times New Roman,
12 pt body (APA 7th edition approved font; see docs/STYLE_GUIDE.md).
"""

from __future__ import annotations

import argparse
import html
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall import PRODUCT_FULL, PRODUCT_NAME  # noqa: E402
from sentinelwall import platform as sw_platform  # noqa: E402
from sentinelwall.agent import risk_score  # noqa: E402
from sentinelwall.config import Config  # noqa: E402
from sentinelwall import firstrun  # noqa: E402
from sentinelwall import backup as backup_mod  # noqa: E402
from sentinelwall import plugins as plugins_mod  # noqa: E402
from sentinelwall import reports as reports_mod  # noqa: E402
from sentinelwall import diagnostics as diagnostics_mod  # noqa: E402
from sentinelwall import compliance as compliance_mod  # noqa: E402
from sentinelwall import copilot as copilot_mod  # noqa: E402
from sentinelwall import cowrie as cowrie_mod  # noqa: E402
from sentinelwall import enforcement  # noqa: E402
from sentinelwall.scamwatch import ScamWatch  # noqa: E402
from sentinelwall.sync import SyncSettings, sync_now  # noqa: E402
from sentinelwall import replay as replay_mod  # noqa: E402
from sentinelwall.feedkeys import FeedKeys  # noqa: E402
from sentinelwall.hashcheck import HashChecker  # noqa: E402
from sentinelwall.masking import mask_device_id, mask_ip, mask_mac  # noqa: E402
from sentinelwall.scanner import FolderWatcher, ScanPipeline  # noqa: E402
from sentinelwall.vpn import ADMIN_NOTE, ADMIN_NOTE_WINDOWS, VpnManager, format_bytes  # noqa: E402
from sentinelwall.enrollment import enroll  # noqa: E402
from sentinelwall.feeds import FeedManager  # noqa: E402
from sentinelwall.policy import PolicySet, parse_natural_rule, PolicyParseError  # noqa: E402
from sentinelwall.quarantine import Vault  # noqa: E402
from sentinelwall.store import Store  # noqa: E402

# Platform engines (Wave 2): the same console serves macOS and
# Windows — the platform layer picks the implementations (pf/TCC/
# ClamAV vs netsh/ConsentStore/ClamAV+Defender). The platform is a
# property of the machine the console runs on, so these are resolved
# once, here.
WATCH = sw_platform.permission_watch()
ON_WINDOWS = sw_platform.is_windows()

# DEC-09 hardening: a form POST larger than this is not a form.
# Oversized or malformed Content-Length values get an HTTP error,
# never an unhandled exception that kills the request thread.
MAX_POST_BYTES = 2 * 1024 * 1024


def av_engine():
    return sw_platform.av_engine()

CSS = """
/* DEC-10 design system: one token set for every page.
   Tokens: --navy (brand), --teal (action), --gold (accent),
   --ink (text), --muted, --line, --danger, --warn.
   Every page is built from .card + these tokens, so a change
   here restyles the whole console coherently. */
:root { --navy: #0b1f3a; --teal: #0f766e; --gold: #c8963e;
        --ink: #14213d; --muted: #5b6b82; --line: #dbe2ec;
        --danger: #b00020; --warn: #e65100; }
body { font-family: -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif;
       margin: 0; background: var(--navy); color: var(--ink); }
.wrap { max-width: 980px; margin: 0 auto; padding: 20px; }
header.brand { color: #fff; padding: 28px 0 8px; }
header.brand h1 { margin: 0; font-size: 30px; letter-spacing: .5px; }
header.brand .full { color: var(--gold); font-size: 15px; letter-spacing: 2px;
                     text-transform: uppercase; margin-top: 2px; }
nav a { color: #9fd8d2; margin-right: 16px; text-decoration: none;
        line-height: 2; }
nav a:hover { text-decoration: underline; }
a:focus-visible, button:focus-visible, input:focus-visible,
select:focus-visible, textarea:focus-visible
  { outline: 3px solid var(--gold); outline-offset: 2px; }
.skip-link { position: absolute; left: -999px; top: 0; background: #fff;
             color: var(--navy); padding: 8px 12px; z-index: 10; }
.skip-link:focus { left: 8px; top: 8px; }
.card { background: #fff; border: 1px solid var(--line);
        border-radius: 12px; padding: 18px 20px;
        margin: 14px 0; box-shadow: 0 2px 8px rgba(0,0,0,.25); }
.sev-critical { border-left: 6px solid var(--danger); }
.sev-high { border-left: 6px solid var(--warn); }
.sev-medium { border-left: 6px solid var(--gold); }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; padding: 6px 8px;
         border-bottom: 1px solid var(--line);
         font-size: 14px; vertical-align: top; }
code { background: #eef; padding: 1px 4px; border-radius: 3px; }
button { background: var(--teal); color: #fff; border: 0;
         border-radius: 6px; padding: 7px 14px; cursor: pointer;
         margin-right: 8px; font-size: 14px; }
button.danger { background: var(--danger); }
button.secondary { background: #fff; color: var(--teal);
                   border: 1.5px solid var(--teal); }
input[type=text], input[type=email], input[type=password],
select, textarea { padding: 7px; width: 420px;
         max-width: 90%; display: block; margin: 8px 0;
         border: 1px solid var(--line); border-radius: 6px;
         font: inherit; }
input[type=checkbox] { width: auto; display: inline; }
label { font-size: 14px; font-weight: 600; }
.muted { color: var(--muted); font-size: 13px; }
.score { font-size: 42px; font-weight: 700; color: var(--teal); }
.badge { display: inline-block; padding: 2px 9px; border-radius: 999px;
         font-size: 12px; font-weight: 700; }
.badge-on { background: #e0f2f1; color: var(--teal); }
.badge-off { background: #eceff1; color: #546e7a; }
.badge-warn { background: #fff3e0; color: var(--warn); }
.bar-row { display: flex; align-items: center; gap: 10px;
           margin: 5px 0; font-size: 13px; }
.bar-label { width: 170px; flex: none; }
.bar-track { flex: 1; background: #eef2f7; border-radius: 6px;
             height: 14px; }
.bar-fill { background: var(--teal); height: 14px; border-radius: 6px;
            min-width: 2px; }
.bar-fill.blocked { background: var(--danger); }
.bar-value { width: 90px; flex: none; color: var(--muted); }
.empty { border: 1.5px dashed var(--line); border-radius: 10px;
         padding: 18px; color: var(--muted); text-align: center;
         margin: 10px 0; }
@media (prefers-reduced-motion: reduce) {
  * { transition: none !important; animation: none !important; }
}
@media print {
  body { background: #fff; font-family: 'Times New Roman', Times, serif;
         font-size: 12pt; }
  header.brand { color: #000; } nav { display: none; }
  .card { box-shadow: none; border: 1px solid #999; }
}
"""


def esc(value) -> str:
    return html.escape(str(value if value is not None else ""))


def fmt_ts(ts) -> str:
    if not ts:
        return "—"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))


class Ctx:
    """Console state. Before the owner's first sign-in (DEC-05) the
    device is not enrolled yet: enrollment happens when the owner
    submits the sign-in form, so the identity capture is visibly tied
    to their information, exactly as the packaged app promises."""

    def __init__(self):
        self.config = Config()
        self.store = Store(self.config.db_path)
        self.owner = firstrun.load_owner(self.config)
        self.device = self._load_device()
        if self.owner is not None and self.device is None:
            # Owner signed in before but the device record is gone
            # (data partially removed): re-enroll. Identity is stable
            # (MAC + device ID), so this restores the same device.
            self.device = enroll(self.config, self.store)
        self.device_id = self.device["device_id"] if self.device else None
        self.feedkeys = FeedKeys(self.config)
        self.feeds = FeedManager(self.config.feeds_dir,
                                 auth_key=self.feedkeys.get("abusech"))
        self.vault = Vault(self.config.vault_dir, self.store)
        self.vpn = VpnManager(self.config, self.store)
        self.policies = PolicySet.load(self.config.policies_path,
                                       self.device_id or "unenrolled")

    def _load_device(self):
        if self.config.device_path.exists():
            try:
                return json.loads(self.config.device_path.read_text())
            except (OSError, json.JSONDecodeError):
                return None
        return None

    @property
    def setup_complete(self) -> bool:
        return self.owner is not None and self.device is not None

    def complete_signin(self, name: str, email: str) -> None:
        record = firstrun.save_owner(self.config, self.store, name, email)
        self.owner = firstrun.load_owner(self.config)
        self.device = record
        self.device_id = record["device_id"]
        self.policies = PolicySet.load(self.config.policies_path,
                                       self.device_id)


CTX = Ctx()


def layout(title: str, body: str, nav: bool = True) -> bytes:
    nav_html = ""
    if nav:
        nav_html = """<nav aria-label="Console"><a href="/">Dashboard</a><a href="/alerts">Alerts</a>
<a href="/quarantine">Quarantine</a><a href="/policies">Policies</a>
<a href="/feeds">Feeds</a><a href="/dns">DNS log</a>
<a href="/vpn">VPN</a><a href="/diagnostics">Diagnostics</a>
<a href="/report">Weekly report</a>
<a href="/antivirus">Antivirus</a>
<a href="/enforcement">Enforcement</a>
<a href="/honeypot">Honeypot</a><a href="/replay">Replay</a>
<a href="/copilot">Copilot</a><a href="/scamwatch">Scam watch</a>
<a href="/compliance">Compliance</a>
<a href="/plugins">Plugins</a>
<a href="/settings">Settings</a></nav>"""
    page = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>{esc(title)} — {esc(PRODUCT_NAME)}</title><style>{CSS}</style></head>
<body><a class="skip-link" href="#content">Skip to content</a>
<div class="wrap">
<header class="brand"><h1>{esc(PRODUCT_NAME)}</h1>
<div class="full">{esc(PRODUCT_FULL)}</div></header>
{nav_html}
<main id="content">
{body}</main></div></body></html>"""
    return page.encode()


# -- DEC-10 console UI state (tour dismissal) -------------------------------
def _ui_state() -> dict:
    path = CTX.config.data_dir / "ui-state.json"
    if path.exists():
        try:
            data = json.loads(path.read_text())
            if isinstance(data, dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
    return {}


def _save_ui_state(state: dict) -> None:
    path = CTX.config.data_dir / "ui-state.json"
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=2))
    import os as _os

    _os.replace(tmp, path)


def _module_gate(path: str) -> str | None:
    """DEC-10 plugin enforcement: if this path belongs to a
    module the owner turned off in the Plugin Center, return the
    module id — the request is refused with an explanation. This
    is server-side: hiding the nav link is not the enforcement."""
    settings = plugins_mod.PluginSettings(CTX.config)
    module = settings.module_for_path(path)
    if module is not None and not settings.enabled(module):
        return module
    return None


def _msg_html(msg: str) -> str:
    """A one-line result banner for the DEC-10 pages."""
    return (f'<div class="card"><p>{esc(msg)}</p></div>'
            if msg else "")


def _module_off_page(module: str) -> bytes:
    info = plugins_mod.MODULES[module]
    body = f"""
<div class="card"><h2>{esc(info['title'])} is turned off</h2>
<p>This module is off in the <a href="/plugins">Plugin Center</a>,
so its pages and actions refuse — that refusal is the setting
working, not an error. Turn it back on there whenever you want
it again.</p></div>"""
    return layout("Module off", body)


def page_signin(msg: str = "") -> bytes:
    """First-run sign-in / enrollment screen (DEC-05). Shown until the
    owner signs in once; the app then enrolls this computer
    automatically — MAC address + device ID + IP are captured by the
    enrollment module, never typed."""
    error = f'<p style="color:#b00020">{esc(msg)}</p>' if msg else ""
    body = f"""
<div class="card"><h2>Welcome — set up protection for this computer</h2>
<p>Enter your name and email once. SentinelWall then enrolls this
computer automatically: it records the machine's <strong>MAC
address</strong>, <strong>device ID</strong>, and <strong>IP
address</strong> itself — you never type them.</p>
{error}
<form method="post" action="/welcome">
<label for="name">Your name</label>
<input type="text" id="name" name="name" autocomplete="name">
<label for="email">Email</label>
<input type="email" id="email" name="email" autocomplete="email">
<button type="submit">Sign in and protect this computer</button>
</form>
<p class="muted">Everything stays on this machine. Wave 1 has no
account server and sends nothing anywhere: the profile and the device
record live in the app's local data folder, and the console is served
on this computer only (127.0.0.1).</p>
<p class="muted">Moving from another install? <a href="/backup">
Restore a backup</a> first — restore only works before the
first sign-in.</p></div>"""
    return layout("Welcome", body, nav=False)


REVEAL_SCRIPT = """
<script>
document.getElementById('reveal-btn').addEventListener('click', function () {
  fetch('/api/identity').then(function (r) { return r.json(); })
    .then(function (d) {
      document.getElementById('id-device').textContent = d.device_id;
      document.getElementById('id-mac').textContent = d.mac;
      document.getElementById('id-ips').textContent = d.ips.join(', ');
      document.getElementById('reveal-btn').style.display = 'none';
    });
});
</script>"""


def _bars(pairs: list[tuple[str, int]], css: str = "") -> str:
    """Horizontal bars from real (label, count) pairs — pure
    presentation of numbers the caller computed from the store."""
    if not pairs:
        return ""
    top = max(v for _, v in pairs) or 1
    rows = ""
    for label, value in pairs:
        width = max(2, round(100 * value / top)) if value else 0
        rows += (f"<div class='bar-row'><span class='bar-label'>"
                 f"{esc(label)}</span><span class='bar-track'>"
                 f"<span class='bar-fill {css}' style='display:block;"
                 f"width:{width}%'></span></span>"
                 f"<span class='bar-value'>{value}</span></div>")
    return rows


def _dashboard_charts() -> str:
    """DEC-10 dashboard charts: alerts by day + engine, and DNS
    blocks by day — computed from the store's real rows at render
    time. Empty data gets a designed empty state, never a fake
    series."""
    now = time.time()
    days = [(time.strftime("%a %m-%d",
                           time.localtime(now - i * 86400)),
             time.strftime("%Y-%m-%d",
                           time.localtime(now - i * 86400)))
            for i in range(6, -1, -1)]
    alerts = CTX.store.alerts(limit=10000)
    dns = CTX.store.dns_entries(limit=10000)

    def day_of(ts: float) -> str:
        return time.strftime("%Y-%m-%d", time.localtime(ts))

    alert_days = [(label, sum(1 for a in alerts
                              if day_of(a["ts"]) == day))
                  for label, day in days]
    engines: dict[str, int] = {}
    for a in alerts:
        if a["ts"] >= now - 7 * 86400:
            engines[a["engine"]] = engines.get(a["engine"], 0) + 1
    engine_pairs = sorted(engines.items(), key=lambda kv: -kv[1])[:6]
    block_days = [(label, sum(1 for e in dns
                              if day_of(e["ts"]) == day
                              and e["verdict"] == "blocked"))
                  for label, day in days]
    parts = ['<div class="card"><h2>Last 7 days — real activity</h2>']
    if any(v for _, v in alert_days):
        parts.append("<h3>Alerts by day</h3>" + _bars(alert_days))
    else:
        parts.append('<div class="empty">No alerts recorded in '
                     'the last 7 days. When an engine produces '
                     'one, it appears here the same day — this '
                     'chart never shows sample data.</div>')
    if engine_pairs:
        parts.append("<h3>Alerts by engine (7 days)</h3>"
                     + _bars(engine_pairs))
    if any(v for _, v in block_days):
        parts.append("<h3>DNS queries blocked by day</h3>"
                     + _bars(block_days, "blocked"))
    else:
        parts.append('<div class="empty">No blocked DNS queries '
                     'recorded in the last 7 days (the sinkhole '
                     'logs verdicts when it runs).</div>')
    parts.append('<p class="muted">Computed from this device\'s '
                 'own store at page load — the same rows the '
                 'Alerts and DNS pages show.</p></div>')
    return "".join(parts)


def _tour_card() -> str:
    """First-run guided tour card (DEC-10). Shown until the owner
    dismisses it; dismissal persists in ui-state.json."""
    if _ui_state().get("tour_dismissed"):
        return ""
    return """
<div class="card"><h2>Start here — a 60-second tour</h2>
<ol>
<li><strong><a href="/diagnostics">Diagnostics</a></strong> —
press one button and every engine proves itself live (including
the EICAR test and the VPN honesty check).</li>
<li><strong><a href="/vpn">VPN</a></strong> — follow the guided
setup checklist; "connected" is claimed only on a fresh
handshake.</li>
<li><strong><a href="/plugins">Plugin Center</a></strong> — see
every module, what it does, and turn any of them off; off is
enforced, not just hidden.</li>
<li><strong><a href="/report">Weekly report</a></strong> — set
the diagnostics schedule and read the week in real numbers.</li>
<li><strong><a href="/backup">Backup</a></strong> — export this
install's record (secrets are excluded by design) before you
ever need it.</li>
</ol>
<form method="post" action="/tour/dismiss">
<button type="submit" class="secondary">Dismiss this tour</button>
</form></div>"""


def page_dashboard() -> bytes:
    d = CTX.device
    ip_list = json.loads(d["ips"] or "[]")
    # DEC-07: identifiers are masked in the server-rendered HTML.
    # Full values are NOT in this page; the reveal button fetches
    # them from /api/identity, and a reload returns to masked.
    masked_ips = ", ".join(mask_ip(ip) for ip in ip_list)
    fake_ctx = {"feeds": CTX.feeds, "store": CTX.store}
    score, notes = risk_score(fake_ctx)
    notes_html = "".join(f"<li>{esc(n)}</li>" for n in notes)
    owner = CTX.owner or {}
    body = f"""
<div class="card"><h2>✓ This computer is protected</h2>
<p><strong>{esc(owner.get('name', ''))}</strong> ·
{esc(owner.get('email', ''))} · signed in
{fmt_ts(owner.get('signed_in_at'))}. Protection runs on this machine
and starts automatically at login.</p></div>
<div class="card"><h2>Device Zero — this machine</h2>
<table>
<tr><th>Hostname</th><td>{esc(d['hostname'])}</td></tr>
<tr><th>Operating system</th><td>{esc(d['os'])} — {esc(d['os_version'])}</td></tr>
<tr><th>Device ID</th><td><code id="id-device">{esc(mask_device_id(d['device_id']))}</code></td></tr>
<tr><th>MAC address</th><td><code id="id-mac">{esc(mask_mac(d['mac']))}</code></td></tr>
<tr><th>IP addresses</th><td><code id="id-ips">{esc(masked_ips)}</code></td></tr>
<tr><th>Enrolled</th><td>{fmt_ts(d['enrolled_at'])}</td></tr>
<tr><th>ClamAV</th><td>{esc(av_engine().status())}</td></tr>
<tr><th>Permission ({esc(WATCH.LABEL)}) watch</th><td>{esc(WATCH.status())}</td></tr>
</table>
<p><button type="button" id="reveal-btn">Show full details</button>
<span class="muted">Device ID, MAC address, and IP addresses are
masked by default (DEC-07): they are vital information an attacker
can exploit, and this screen may be shared or screenshotted. Full
values appear only when you click Show, and are masked again on
reload.</span></p>
{REVEAL_SCRIPT}
</div>
<div class="card"><h2>Risk score</h2><div class="score">{score} / 100</div>
<ul>{notes_html}</ul>
<p class="muted">The score is computed only from live signals above —
feeds current, antivirus present, permission watch active, open
critical alerts. The formula lives in sentinelwall/agent.py
(risk_score) and is published, not hidden.</p></div>
<div class="card"><h2>Honest capability labels</h2>
<p>File protection is <strong>on-arrival scanning</strong> (watched
folders, within seconds) — not kernel pre-execution blocking. No TLS
content inspection: SentinelWall inspects domains, IPs, metadata, and
files. DNS filtering can be bypassed by apps with hard-coded
DNS-over-HTTPS; that limit is stated, not hidden.</p></div>"""
    body = body.replace(
        '<div class="card"><h2>Risk score</h2>',
        _tour_card() + '<div class="card"><h2>Risk score</h2>', 1)
    body += _dashboard_charts()
    return layout("Dashboard", body)


def page_alerts() -> bytes:
    rows = []
    for a in CTX.store.alerts():
        ev = "".join(f"<li>{esc(e)}</li>" for e in a["evidence"])
        help_ = copilot_mod.explain_alert(a)
        actions = "".join(f"<li>{esc(x)}</li>" for x in help_["actions"])
        rows.append(f"""
<div class="card sev-{esc(a['severity'])}">
<strong>{esc(a['title'])}</strong>
<span class="muted">· {esc(a['severity'])} · {esc(a['engine'])} ·
{fmt_ts(a['ts'])}</span>
<p>{esc(a['explanation'])}</p>
<ul>{ev}</ul>
<p><strong>Copilot — what this means:</strong> {esc(help_['meaning'])}</p>
<p><strong>Suggested next steps</strong> <span class="muted">
({esc(help_['note'])})</span>:</p>
<ul>{actions}</ul></div>""")
    if not rows:
        rows.append('<div class="card">No alerts yet. Alerts appear '
                    'only when an engine produces real evidence — '
                    'this page never shows sample threats.</div>')
    return layout("Alerts", "".join(rows))


def page_quarantine() -> bytes:
    rows = []
    for item in CTX.vault.items():
        actions = ""
        if item["status"] == "quarantined":
            actions = f"""
<form method="post" action="/quarantine/restore" style="display:inline">
<input type="hidden" name="id" value="{esc(item['id'])}">
<button type="submit">Restore</button></form>
<form method="post" action="/quarantine/delete" style="display:inline">
<input type="hidden" name="id" value="{esc(item['id'])}">
<button type="submit" class="danger">Delete permanently</button></form>"""
        ev = "".join(f"<li>{esc(e)}</li>" for e in item["evidence"])
        rows.append(f"""
<div class="card"><strong>{esc(item['original_name'])}</strong>
<span class="muted">· status: {esc(item['status'])} ·
{fmt_ts(item['quarantined_at'])}</span>
<table>
<tr><th>SHA-256</th><td><code>{esc(item['sha256'])}</code></td></tr>
<tr><th>Size</th><td>{esc(item['size'])} bytes</td></tr>
<tr><th>Original path</th><td>{esc(item['original_path'])}</td></tr>
<tr><th>Where it came from</th><td>{esc(item['where_from'] or 'not recorded by the system')}</td></tr>
<tr><th>Caught by</th><td>{esc(item['engine'])} — {esc(item['verdict'])}</td></tr>
</table><ul>{ev}</ul>{actions}</div>""")
    if not rows:
        rows.append('<div class="card">The vault is empty. Files land '
                    'here only when an engine catches them.</div>')
    return layout("Quarantine", "".join(rows))


def page_policies(msg: str = "") -> bytes:
    CTX.policies = PolicySet.load(CTX.config.policies_path, CTX.device_id)
    rows = "".join(
        f"<tr><td>{esc(r.action)}</td><td>{esc(r.target_type)}</td>"
        f"<td>{esc(r.target)}</td><td>{esc(r.device)}</td>"
        f"<td>{esc(r.source)}</td></tr>"
        for r in CTX.policies.rules)
    body = f"""
<div class="card"><h2>Per-device policies — this device</h2>
<p>{esc(msg)}</p>
<form method="post" action="/policies/add">
<input type="text" name="rule" placeholder="block facebook.com on this computer">
<button type="submit">Apply rule</button></form>
<p class="muted">Plain-language rules compile to real DNS + firewall
entries. Grammar: <code>block &lt;domain&gt;</code>,
<code>allow &lt;domain&gt;</code>, <code>block ip &lt;address&gt;</code>.
Anything outside the grammar is refused, never guessed.</p>
<table><tr><th>Action</th><th>Type</th><th>Target</th><th>Device</th>
<th>Source</th></tr>{rows}</table></div>"""
    return layout("Policies", body)


def page_feeds() -> bytes:
    rows = ""
    for r in CTX.feeds.feed_status():
        when = fmt_ts(r["last_fetched"]) if r["last_fetched"] else "not yet fetched"
        rows += (f"<tr><td>{esc(r['label'])}</td><td>{esc(r['state'])}</td>"
                 f"<td>{esc(r['entries'])}</td><td>{esc(when)}</td></tr>")
    body = f"""
<div class="card"><h2>Threat-intel feeds</h2>
<table><tr><th>Feed</th><th>State</th><th>Entries</th>
<th>Last successful fetch</th></tr>{rows}</table>
<p class="muted">A feed shows “current” only after a real fetch has
succeeded. Run <code>python -m sentinelwall.agent update-feeds</code>
(or feeds/update_feeds.py) to fetch. Timestamps are never invented.</p>
</div>"""
    return layout("Feeds", body)


def _display_endpoint(endpoint: str) -> str:
    """DEC-07: an endpoint that is an IP address is masked like
    every other address in the app; a hostname is not an
    identifier and is shown as-is."""
    if not endpoint:
        return "—"
    host, sep, port = endpoint.rpartition(":")
    candidate = host if sep else endpoint
    parts = candidate.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return mask_ip(candidate) + (f":{port}" if sep else "")
    return endpoint


_STEP_MARKS = {"done": "✓", "current": "→", "todo": "·"}


def _setup_checklist_html() -> str:
    """The guided VPN Setup flow (DEC-09): five steps rendered from
    the manager's real state machine — never from stored claims."""
    setup = CTX.vpn.setup_state()
    items = ""
    for step in setup["steps"]:
        mark = _STEP_MARKS.get(step["state"], "·")
        action = (f"<p class='muted'>{esc(step['action'])}</p>"
                  if step.get("action") else "")
        items += (f"<tr><td>{mark}</td><td><strong>"
                  f"{esc(step['title'])}</strong><br>"
                  f"{esc(step['detail'])}{action}</td>"
                  f"<td>{esc(step['state'])}</td></tr>")
    ac = setup["autoconnect"]
    ac_state = ("on — the agent attempts one connect at startup "
                f"for “{ac['config']}”"
                if ac["enabled"] else "off (the default)")
    options = "".join(
        f'<option value="{esc(c["name"])}"'
        + (" selected" if ac.get("config") == c["name"] else "")
        + f'>{esc(c["name"])}</option>'
        for c in CTX.vpn.configs())
    checked = " checked" if ac["enabled"] else ""
    return f"""
<div class="card"><h2>VPN Setup — guided (DEC-09)</h2>
<table><tr><th></th><th>Step</th><th>State</th></tr>{items}</table>
<p class="muted">Every state above is read back from this machine
right now — tools, files, and the live handshake. “Connected” is
claimed only when the verification step sees a fresh handshake.</p>
<h3>Auto-connect at login</h3>
<p>Currently <strong>{esc(ac_state)}</strong>. The agent reads this
setting once at startup and attempts one connect; if administrator
rights are needed, the attempt is recorded in the audit log and the
tunnel stays down — auto-connect never escalates silently.</p>
<form method="post" action="/vpn/autoconnect">
<label><input type="checkbox" name="enabled" value="1"{checked}>
 Connect automatically at login</label>
<select name="config">{options}</select>
<button type="submit">Save auto-connect</button></form></div>"""


def _peer_pair_html(pair: dict | None) -> str:
    """Device-to-device generator card (DEC-09). When `pair` is a
    fresh generation result, its hand-off text is shown in a
    read-only box: public keys and a placeholder only — there is
    no private key in it to leak."""
    result_html = ""
    if pair is not None:
        if pair.get("ok"):
            warnings = "".join(
                f"<li>{esc(w)}</li>" for w in pair["warnings"])
            result_html = f"""
<h3>Hand-off for {esc(pair['peer_name'])} — ready</h3>
<p>This machine is <strong>{esc(pair['local_address'])}</strong>;
{esc(pair['peer_name'])} will be
<strong>{esc(pair['peer_address'])}</strong> on the tunnel
(10.66.0.0/24). Copy the text below to the other machine (any
channel — it contains no private key) and complete it there:
SentinelWall → VPN → “Complete a peer configuration”. This
machine's public key in the text is safe to share.</p>
<textarea readonly rows="16" cols="70"
style="display:block;margin:8px 0">{esc(pair['peer_config_text'])}</textarea>
{f"<ul>{warnings}</ul>" if warnings else ""}"""
        else:
            result_html = (f"<p>Pair not generated: "
                           f"{esc(pair['reason'])}</p>")
    return f"""
<div class="card"><h2>Device-to-device tunnel (DEC-09)</h2>
<p>Connect two of your own computers — for example this Mac and a
Windows PC — with no subscription and no third party. Keys are
generated <strong>on each machine</strong>: the hand-off text
carries only public keys and a placeholder where the other
machine's own private key belongs. A private key never crosses.</p>
<p class="muted">On the same home/office network the tunnel works
as soon as both sides run. From the internet, one side must be
reachable — a public address or a router port-forward to its UDP
listen port, set as that side's Endpoint. Without that, an
internet tunnel cannot start, and this page says so rather than
pretending.</p>
{result_html}
<form method="post" action="/vpn/peerpair">
<label for="pp-peer">Other machine's name</label>
<input type="text" id="pp-peer" name="peer_name"
 placeholder="Windows PC">
<label for="pp-key">Other machine's public key (optional — can be
filled in later)</label>
<input type="text" id="pp-key" name="peer_public_key"
 placeholder="shown on the other machine's VPN page">
<label for="pp-endpoint">Other machine's endpoint (optional,
host:port)</label>
<input type="text" id="pp-endpoint" name="peer_endpoint"
 placeholder="192.168.1.20:51820">
<label for="pp-local">This machine's endpoint as the other side
sees it (optional — defaults to this machine's LAN address)</label>
<input type="text" id="pp-local" name="local_endpoint"
 placeholder="192.168.1.10:51820">
<button type="submit">Generate tunnel pair</button></form>
<h3>Complete a peer configuration</h3>
<p class="muted">Received a hand-off from your other machine?
Paste it here — SentinelWall inserts THIS machine's own private
key in place of the placeholder and imports the result. A file
carrying a real private key that is not the placeholder is
refused: this machine never stores another machine's private
key.</p>
<form method="post" action="/vpn/peerpair/complete">
<label for="pc-name">Name</label>
<input type="text" id="pc-name" name="name" placeholder="mac-studio">
<label for="pc-text">Hand-off text</label>
<textarea id="pc-text" name="conf" rows="10" cols="70"
style="display:block;margin:8px 0"></textarea>
<button type="submit">Complete and import</button></form>
<h3>Set a peer public key</h3>
<p class="muted">For a tunnel generated before the other machine's
key was known: paste its public key (safe to share) to finish the
pairing.</p>
<form method="post" action="/vpn/peerkey">
<label for="pk-name">Configuration name</label>
<input type="text" id="pk-name" name="name" placeholder="pair-windows-pc">
<label for="pk-key">Peer public key</label>
<input type="text" id="pk-key" name="public_key">
<button type="submit">Set peer public key</button></form></div>"""


def _peer_age_text(age: int | None) -> str:
    if age is None:
        return "never (no handshake recorded)"
    if age < 90:
        return f"{age} seconds ago"
    if age < 5400:
        return f"{age // 60} minutes ago"
    if age < 172800:
        return f"{age // 3600} hours ago"
    return f"{age // 86400} days ago"


def _peers_html() -> str:
    """DEC-10 peer management: per configuration, the peer list
    with per-peer allowed IPs, live handshake age and transfer
    counters from `wg show`, an add-peer form, and per-peer
    removal. Public keys are shown truncated — they are safe to
    share, but a full key is noise on screen."""
    configs = CTX.vpn.configs()
    if not configs:
        return ""
    parts = ['<div class="card"><h2>Peers</h2>']
    for cfg in configs:
        name = cfg["name"]
        peers = CTX.vpn.peers(name)
        parts.append(f"<h3>{esc(name)}</h3>")
        if not peers:
            parts.append('<div class="empty">No peers in this '
                         'configuration.</div>')
        else:
            rows = ""
            totals = []
            for peer in peers:
                short = peer["public_key"][:12] + "…"
                endpoint = peer["endpoint"] or "—"
                if peer["endpoint"]:
                    endpoint = _display_endpoint(peer["endpoint"])
                rx = peer["transfer_received_bytes"]
                tx = peer["transfer_sent_bytes"]
                totals.append(
                    (f"peer {peer['public_key'][:8]}…",
                     (rx or 0) + (tx or 0)))
                rows += f"""<tr><td><code>{esc(short)}</code></td>
<td>{esc(endpoint)}</td><td>{esc(peer['allowed_ips'])}</td>
<td>{esc(_peer_age_text(peer['handshake_age_seconds']))}</td>
<td>{esc(format_bytes(rx))} received · {esc(format_bytes(tx))} sent</td>
<td><form method="post" action="/vpn/peer/remove"
style="display:inline">
<input type="hidden" name="config" value="{esc(name)}">
<input type="hidden" name="public_key"
value="{esc(peer['public_key'])}">
<button type="submit" class="danger">Remove peer</button>
</form></td></tr>"""
            parts.append(
                "<table><tr><th>Peer (public key)</th>"
                "<th>Endpoint</th><th>Allowed IPs</th>"
                "<th>Last handshake</th><th>Transfer</th>"
                "<th></th></tr>" + rows + "</table>")
            if any(v for _, v in totals):
                parts.append("<h4>Transfer by peer (received + "
                             "sent, from wg counters)</h4>"
                             + _bars(totals))
            parts.append(
                '<p class="muted">Handshake ages and transfer '
                'counters come from a live <code>wg show</code> '
                'read at page load; a peer with no live entry '
                'reads "never" — nothing is estimated.</p>')
        parts.append(f"""<form method="post" action="/vpn/peer/add">
<input type="hidden" name="config" value="{esc(name)}">
<label>Peer public key <input type="text" name="public_key"
required></label>
<label>Allowed IPs (e.g. 10.66.0.3/32)
<input type="text" name="allowed_ips" required></label>
<label>Endpoint (optional, host:port)
<input type="text" name="endpoint"></label>
<button type="submit">Add peer to {esc(name)}</button></form>""")
    parts.append("</div>")
    return "".join(parts)


def _handoff_html() -> str:
    card = CTX.vpn.handoff_card()
    if not card["ok"]:
        return ('<div class="card"><h2>Hand-off card</h2>'
                '<div class="empty">' + esc(card["reason"])
                + "</div></div>")
    return f"""<div class="card"><h2>This machine's hand-off card</h2>
<p>Everything another of your machines needs to peer with this
one — the public key, tunnel address, and LAN endpoint. Public
keys are safe to share; this card contains <strong>no private
key</strong> (private keys are generated on, and never leave,
their own machine).</p>
<p><a href="/vpn/handoff.txt">Download the hand-off card
(.txt)</a></p>
<pre>{esc(card['text'])}</pre></div>"""


def page_vpn(msg: str = "", extra: str = "",
             pair: dict | None = None) -> bytes:
    admin_note = ADMIN_NOTE_WINDOWS if ON_WINDOWS else ADMIN_NOTE
    status = CTX.vpn.status()
    tools = status["tools"]
    tools_txt = ("installed" if tools["installed"] else
                 "not installed — install WireGuard to use the VPN; "
                 "nothing is simulated in its place")
    rows = ""
    for cfg in status["configs"]:
        mode = CTX.vpn.tunnel_mode(cfg["name"])
        other = "split" if mode == "full" else "full"
        rows += f"""
<tr><td>{esc(cfg['name'])}</td>
<td>{esc(_display_endpoint(cfg['endpoint']))}</td>
<td>{esc(cfg['allowed_ips'])}</td><td>{esc(mode)} tunnel</td>
<td><form method="post" action="/vpn/connect" style="display:inline">
<input type="hidden" name="name" value="{esc(cfg['name'])}">
<button type="submit">Connect</button></form>
<form method="post" action="/vpn/disconnect" style="display:inline">
<input type="hidden" name="name" value="{esc(cfg['name'])}">
<button type="submit">Disconnect</button></form>
<form method="post" action="/vpn/mode" style="display:inline">
<input type="hidden" name="name" value="{esc(cfg['name'])}">
<input type="hidden" name="mode" value="{other}">
<button type="submit">Switch to {other} tunnel</button></form>
<form method="post" action="/vpn/killswitch" style="display:inline">
<input type="hidden" name="name" value="{esc(cfg['name'])}">
<input type="text" name="interface" value="wg0" size="6"
 title="Tunnel interface (wg0 on Linux, utunN on macOS — see wg show)">
<button type="submit">Kill-switch preview</button></form>
<form method="post" action="/vpn/remove" style="display:inline">
<input type="hidden" name="name" value="{esc(cfg['name'])}">
<button type="submit" class="danger">Remove</button></form></td></tr>"""
    if not rows:
        rows = ('<tr><td colspan="5">No configurations imported yet. '
                'Import a WireGuard .conf below, or generate a '
                'device-to-device tunnel.</td></tr>')
    pubkey = status["client_public_key"]
    pubkey_html = (f"<code>{esc(pubkey)}</code>" if pubkey else
                   "none generated yet")
    body = f"""
<div class="card"><h2>VPN — WireGuard tunnel (DEC-06, DEC-09)</h2>
<p>{esc(msg)}</p>
<table>
<tr><th>WireGuard tools</th><td>{esc(tools_txt)}</td></tr>
<tr><th>Tunnel state</th><td><strong>{esc(status['state'])}</strong> —
{esc(status['detail'])}</td></tr>
<tr><th>Your client public key</th><td>{pubkey_html}
<form method="post" action="/vpn/keypair" style="display:inline">
<button type="submit">Generate new keypair</button></form></td></tr>
</table>
<p class="muted">State comes from the machine's real WireGuard
interfaces (<code>wg show</code>): “connected” is shown only with a
live interface and a recent handshake. {esc(admin_note)}</p></div>
{_setup_checklist_html()}
<div class="card"><h2>Imported configurations</h2>
<table><tr><th>Name</th><th>Server (endpoint)</th><th>Allowed IPs</th>
<th>Mode</th><th>Actions</th></tr>{rows}</table>
{extra}</div>
{_peer_pair_html(pair)}
<div class="card"><h2>Import a WireGuard configuration</h2>
<form method="post" action="/vpn/import">
<label for="vpn-name">Name</label>
<input type="text" id="vpn-name" name="name" placeholder="office">
<label for="vpn-conf">Configuration (.conf contents)</label>
<textarea id="vpn-conf" name="conf" rows="10" cols="70"
style="display:block;margin:8px 0"></textarea>
<button type="submit">Import configuration</button></form>
<p class="muted">A .conf contains a private key. It is stored only in
this app's local data folder with owner-only permissions, is never
shown back here, and never leaves this machine.</p></div>"""
    body += _peers_html() + _handoff_html()
    return layout("VPN", body)


_DIAG_MARKS = {"pass": "✓ pass", "fail": "✗ fail",
               "not-available": "— not available"}


def page_diagnostics(result: dict | None = None) -> bytes:
    """Diagnostics — "Verify protection" (DEC-09). Renders the
    record of a run (just-run or the stored last run). No
    identifiers appear: the device header uses the masked device
    ID (DEC-07), and check evidence carries states and counts
    only."""
    record = result or diagnostics_mod.last_run(CTX.config)
    device = CTX.device or {}
    masked_id = mask_device_id(device.get("device_id", ""))
    if record is None:
        results_html = ("<p>No diagnostics run yet on this "
                        "machine. Run one — every check is safe: "
                        "the test files are temporary and cleaned "
                        "up, and nothing leaves this machine.</p>")
        summary_html = ""
        ran_html = ""
    else:
        rows = ""
        for r in record["results"]:
            evidence_items = "".join(
                f"<li>{esc(e)}</li>" for e in r.get("evidence", []))
            evidence_html = (f"<ul>{evidence_items}</ul>"
                             if evidence_items else "")
            rows += (f"<tr><td>{esc(_DIAG_MARKS.get(r['state'], r['state']))}</td>"
                     f"<td><strong>{esc(r['title'])}</strong><br>"
                     f"{esc(r['detail'])}{evidence_html}</td></tr>")
        results_html = (f"<table><tr><th>Result</th><th>Check</th>"
                        f"</tr>{rows}</table>")
        summary_html = (f"<p><strong>Plain summary:</strong> "
                        f"{esc(record['plain_summary'])}</p>")
        ran_html = (f"<p class='muted'>Last run: "
                    f"{esc(fmt_ts(record['ran_at']))} on device "
                    f"{esc(masked_id)}.</p>")
    body = f"""
<div class="card"><h2>Diagnostics — verify protection (DEC-09)</h2>
<p>One button runs live checks of every engine on this machine:
the DNS sinkhole must sink a test domain, the scanner must catch
the EICAR standard test file (a harmless published string — it is
quarantined, verified, and securely deleted), the vault must
round-trip a file intact, and the VPN must never claim
“connected” without a fresh handshake. A check that cannot run
here says “not available” — it never guesses.</p>
<form method="post" action="/diagnostics/run">
<button type="submit">Run diagnostics now</button></form>
{ran_html}
{summary_html}
{results_html}</div>"""
    return layout("Diagnostics", body)


def page_antivirus(msg: str = "", scan_results: list | None = None) -> bytes:
    clam = av_engine()
    version = clam.version()
    sig = clam.signature_status()
    if version:
        version_txt = (f"ClamAV {esc(version['engine'])} · signature "
                       f"database {esc(version['database'])} "
                       f"({esc(version['database_date'])})")
    else:
        version_txt = "not installed"
    if sig["state"] == "present":
        files = "".join(
            f"<tr><td>{esc(f['name'])}</td><td>{fmt_ts(f['modified'])}</td>"
            "</tr>" for f in sig["files"])
        sig_html = f"""
<p>Signature files in <code>{esc(sig['directory'])}</code>; the
freshest is {sig['freshest_age_days']:.1f} day(s) old.</p>
<table><tr><th>File</th><th>Last modified</th></tr>{files}</table>"""
    else:
        sig_html = f"<p>Signature state: {esc(sig['state'])}.</p>"
    scan_html = ""
    if scan_results is not None:
        counts: dict[str, int] = {}
        for r in scan_results:
            counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
        summary = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items()))
        scan_html = (f"<p>Scan finished — {len(scan_results)} file(s) "
                     f"checked. {esc(summary or 'nothing to report')}."
                     "</p>")
    defender_html = ""
    if ON_WINDOWS and hasattr(clam, "defender"):
        defender = clam.defender()
        if defender["state"] == "available":
            def yn(value):
                return "on" if value else "off"

            defender_html = f"""
<h3>Windows Defender (built into Windows — read-only)</h3>
<table>
<tr><th>Antivirus</th><td>{yn(defender['antivirus_enabled'])}</td></tr>
<tr><th>Real-time protection</th><td>{yn(defender['realtime_protection_enabled'])}</td></tr>
<tr><th>Behavior monitoring</th><td>{yn(defender['behavior_monitor_enabled'])}</td></tr>
<tr><th>Network inspection (NIS)</th><td>{yn(defender['nis_enabled'])}</td></tr>
<tr><th>Signature version</th><td>{esc(defender['signature_version'] or '—')}</td></tr>
<tr><th>Signatures last updated</th><td>{esc(defender['signature_last_updated'] or '—')}</td></tr>
</table>
<p class="muted">Read live from Get-MpComputerStatus.
SentinelWall only reads Defender's status — it never changes a
Defender setting.</p>"""
        else:
            defender_html = (f"<h3>Windows Defender</h3><p>"
                             f"{esc(defender['reason'])}</p>")
    title = ("Antivirus — ClamAV & Windows Defender" if ON_WINDOWS
             else "Antivirus — ClamAV")
    install_note = (
        "Installing ClamAV itself is an owner step (the ClamAV for "
        "Windows installer); SentinelWall does not install system "
        "software." if ON_WINDOWS else
        "Installing ClamAV itself is an owner step on the Mac "
        "(Homebrew or the ClamAV installer); SentinelWall does not "
        "install system software.")
    body = f"""
<div class="card"><h2>{esc(title)}</h2>
<p>{esc(msg)}</p>
<table>
<tr><th>Engine</th><td>{esc(clam.status())}</td></tr>
<tr><th>Version</th><td>{version_txt}</td></tr>
</table>
{sig_html}
{defender_html}
{scan_html}
<form method="post" action="/antivirus/scan" style="display:inline">
<button type="submit">Scan watched folders now</button></form>
<form method="post" action="/antivirus/update" style="display:inline">
<button type="submit">Update signatures (freshclam)</button></form>
<p class="muted">Scanning runs the real pipeline (hash set → PDF
structure → RAT match → ClamAV) over Downloads, Desktop, and
Documents. When ClamAV is not installed the page says so and the
other layers still run — absence is a status, never a silent
pass. {esc(install_note)}</p></div>"""
    return layout("Antivirus", body)


def page_enforcement() -> bytes:
    CTX.policies = PolicySet.load(CTX.config.policies_path, CTX.device_id)
    panel = enforcement.build_checklist(CTX.config, CTX.policies)
    rows = ""
    for step in panel["steps"]:
        if step["done"] is True:
            state = "✓ done"
        elif step["done"] is False:
            state = "not yet"
        else:
            state = "needs admin step"
        admin = (f"<br><span class='muted'>Admin step: "
                 f"{esc(step['admin_step'])}</span>"
                 if step["admin_step"] and step["done"] is not True
                 else "")
        rows += (f"<tr><td>{esc(step['title'])}</td><td>{state}</td>"
                 f"<td>{esc(step['detail'])}{admin}</td></tr>")
    body = f"""
<div class="card"><h2>Enforcement — is protection actually on?</h2>
<table><tr><th>Step</th><th>State</th><th>What the machine says</th>
</tr>{rows}</table>
<p class="muted">Every state above is read back from the machine
(live firewall rules, real resolver configuration) — not assumed
from the fact that rules were generated. Steps that need
administrator rights show the exact action; SentinelWall never
runs sudo or elevates itself.</p></div>
<div class="card"><h2>Generated firewall rules (preview)</h2>
<pre>{esc(panel['expected_rules'])}</pre>
<p class="muted">These are the rules your current policies
generate for this platform's firewall (the com.sentinelwall pf
anchor on macOS; netsh advfirewall commands on Windows). Preview
only — loading them is the admin step in the checklist.</p></div>"""
    return layout("Enforcement", body)


def page_settings(msg: str = "", feed_results: list | None = None,
                  sync_msg: str = "") -> bytes:
    sync_settings = SyncSettings(CTX.config).load()
    key_state = CTX.feedkeys.status()
    abusech = "saved (value never shown)" if key_state["abusech"] \
        else "not saved"
    results_html = ""
    if feed_results is not None:
        items = ""
        for r in feed_results:
            if r.get("ok"):
                items += (f"<li>{esc(r['feed'])}: fetched, "
                          f"{esc(r.get('entries', 0))} entries.</li>")
            else:
                items += (f"<li>{esc(r['feed'])}: not fetched — "
                          f"{esc(r.get('error', 'failed'))}</li>")
        results_html = f"<ul>{items}</ul>"
    body = f"""
<div class="card"><h2>Settings — threat-feed keys</h2>
<p>{esc(msg)}</p>
<table>
<tr><th>abuse.ch Auth-Key</th><td>{esc(abusech)}</td></tr>
</table>
<form method="post" action="/settings/key">
<label for="abusech">Paste your abuse.ch Auth-Key</label>
<input type="password" id="abusech" name="abusech" autocomplete="off">
<button type="submit">Save key</button></form>
<form method="post" action="/settings/key/clear">
<button type="submit" class="danger">Remove saved key</button></form>
<form method="post" action="/settings/fetch">
<button type="submit">Fetch feeds now</button></form>
{results_html}
<p class="muted">The key unlocks the URLhaus and MalwareBazaar
exports, which abuse.ch moved behind a free account key in 2025.
It is stored only in this app's local data folder with owner-only
(0600) permissions, is never shown back, never logged, and is sent
only as a header to abuse.ch. Creating the free abuse.ch account
is an owner step (abuse.ch website). There is no PhishTank key
field because the feed loaders do not include a PhishTank feed —
a key for a feed that does not exist would be theatre.</p></div>
<div class="card"><h2>Settings — hosted sync (Wave 5)</h2>
<p>{esc(sync_msg)}</p>
<form method="post" action="/settings/sync">
<label for="sync-endpoint">Hosted console ingest endpoint</label>
<input type="text" id="sync-endpoint" name="endpoint"
 value="{esc(sync_settings['endpoint'])}">
<label><input type="checkbox" name="enabled" value="1"
 {'checked' if sync_settings['enabled'] else ''}>
 Enable hosted sync</label>
<button type="submit">Save sync settings</button></form>
<form method="post" action="/settings/sync/now">
<button type="submit">Sync now</button></form>
<p class="muted">Sync is <strong>off by default</strong>: while it
is off, this app sends nothing anywhere. If you enable it, this
device sends its status (identity, risk score, recent alerts) to
the endpoint above, authenticated with this device's own token.
The hosted console itself is built but <strong>not deployed</strong>
— it goes live only on your explicit go-ahead.</p></div>
<div class="card"><h2>More tools</h2>
<p><a href="/plugins">Plugin Center</a> — every module, its real
status, and on/off switches that the server enforces.</p>
<p><a href="/backup">Backup &amp; restore</a> — export this
install's record as a zip (secrets excluded by design) or
restore one into a fresh install.</p>
<p><a href="/report">Weekly report</a> — the week in real
numbers, plus the diagnostics schedule.</p></div>"""
    return layout("Settings", body)


def page_honeypot(msg: str = "") -> bytes:
    cfg = cowrie_mod.CowrieConfig(CTX.config)
    status = cfg.status()
    current = cfg.log_path() or ""
    body = f"""
<div class="card"><h2>Honeypot — Cowrie decoy (Wave 3)</h2>
<p>{esc(msg)}</p>
<table>
<tr><th>State</th><td><strong>{esc(status['state'])}</strong></td></tr>
<tr><th>Detail</th><td>{esc(status['detail'])}</td></tr>
</table>
<form method="post" action="/honeypot/path">
<label for="cowrie-path">Path to Cowrie's JSON log (cowrie.json)</label>
<input type="text" id="cowrie-path" name="log_path"
 value="{esc(current)}">
<button type="submit">Save log path</button></form>
<form method="post" action="/honeypot/import">
<button type="submit">Import new log lines now</button></form>
<p class="muted">Cowrie is a separate open-source honeypot;
SentinelWall imports its real log lines (failed logins, a successful
login, typed commands) and turns them into alerts. No log file means
“not connected” — this page never shows sample sessions. Whether
Cowrie faces the LAN only or the internet is the owner's decision
(build plan §9).</p></div>"""
    return layout("Honeypot", body)


def page_replay(params: dict) -> bytes:
    alerts = CTX.store.alerts(limit=100)
    if "incident" not in params:
        rows = "".join(
            f"""<tr><td>{fmt_ts(a['ts'])}</td>
<td>{esc(a['severity'])}</td><td>{esc(a['title'])}</td>
<td><a href="/replay?incident={a['id']}">Replay</a></td></tr>"""
            for a in alerts)
        if not rows:
            rows = ('<tr><td colspan="4">No alerts yet — a replay '
                    'needs a real incident to reconstruct.</td></tr>')
        body = f"""
<div class="card"><h2>Attack Replay (Wave 3)</h2>
<p>Pick an alert. The replay rebuilds the hour around it from the
real record — DNS queries, engine events, alerts, and actions —
in the order they actually happened. Nothing is dramatised.</p>
<table><tr><th>Time</th><th>Severity</th><th>Alert</th><th></th>
</tr>{rows}</table></div>"""
        return layout("Replay", body)
    try:
        incident_id = int(params["incident"])
    except (TypeError, ValueError):
        return layout("Replay",
                      '<div class="card">Unknown incident.</div>')
    incident = replay_mod.build_incident(CTX.store, incident_id)
    if incident is None:
        return layout("Replay",
                      '<div class="card">That alert no longer '
                      'exists.</div>')
    steps = incident["steps"]
    total = len(steps)
    try:
        upto = int(params.get("step", total))
    except (TypeError, ValueError):
        upto = total
    upto = max(1, min(upto, total)) if total else 0
    rows = ""
    for step in steps[:upto]:
        anchor = ' style="border-left:6px solid #b00020"' \
            if step.get("anchor") else ""
        rows += f"""<tr{anchor}><td>{step['step']}</td>
<td>{fmt_ts(step['ts'])}</td><td>+{step['offset_seconds']}s</td>
<td>{esc(step['kind'])}</td><td><strong>{esc(step['label'])}</strong>
<br><span class="muted">{esc(step['detail'])}</span></td></tr>"""
    controls = f"""
<p>
<a href="/replay?incident={incident_id}&step={max(1, upto - 1)}">
<button type="button">← Step back</button></a>
<a href="/replay?incident={incident_id}&step={min(total, upto + 1)}">
<button type="button">Step forward →</button></a>
<a href="/replay?incident={incident_id}&step={total}">
<button type="button">Show all {total} steps</button></a>
<a href="/replay?incident={incident_id}&step=1&play=1">
<button type="button">▶ Play</button></a>
<a href="/replay"><button type="button">All incidents</button></a>
</p>"""
    play_script = ""
    if params.get("play") == "1" and upto < total:
        play_script = f"""
<script>setTimeout(function () {{
  window.location = "/replay?incident={incident_id}&step={upto + 1}&play=1";
}}, 1200);</script>"""
    anchor = incident["anchor"]
    body = f"""
<div class="card"><h2>Replay — {esc(anchor['title'])}</h2>
<p class="muted">Anchor alert: {esc(anchor['severity'])} ·
{esc(anchor['engine'])} · {fmt_ts(anchor['ts'])}. Showing step
{upto} of {total}. Every row below is a real record from the
store, in real timestamp order.</p>
{controls}
<table><tr><th>#</th><th>Time</th><th>Offset</th><th>Kind</th>
<th>What happened</th></tr>{rows}</table>
{play_script}</div>"""
    return layout("Replay", body)


def page_copilot(result: dict | None = None) -> bytes:
    result_html = ""
    if result is not None:
        findings = "".join(
            f"<li><strong>{esc(f['check'])}</strong> "
            f"({esc(f['severity'])}): {esc(f['detail'])}</li>"
            for f in result["findings"])
        if not findings:
            findings = "<li>No pattern matched in the pasted text.</li>"
        result_html = f"""
<div class="card"><h3>Verdict</h3>
<p><strong>{esc(result['verdict'])}</strong></p>
<ul>{findings}</ul>
<p class="muted">{esc(result['honesty'])}</p></div>"""
    body = f"""
<div class="card"><h2>Copilot — check this message (Wave 4)</h2>
<p>Paste a suspicious email — headers and all, if you have them —
and the copilot checks it with pattern rules: sender vs reply-to
domains, links whose text does not match where they go, urgency
and money phrases, and sender domains that imitate brands on your
Scam watch list. The text is analyzed on this machine only and is
not stored.</p>
<form method="post" action="/copilot/check">
<textarea name="message" rows="12" cols="80"
style="display:block;margin:8px 0;max-width:95%"></textarea>
<button type="submit">Check this message</button></form>
<p class="muted">{esc(copilot_mod.HONESTY_LINE)}</p></div>
{result_html}"""
    return layout("Copilot", body)


def page_scamwatch(msg: str = "", check: dict | None = None,
                   scan: list | None = None) -> bytes:
    watch = ScamWatch(CTX.config)
    watched = watch.watched()
    watched_rows = "".join(
        f"""<tr><td>{esc(d)}</td>
<td><form method="post" action="/scamwatch/remove"
 style="display:inline">
<input type="hidden" name="domain" value="{esc(d)}">
<button type="submit" class="danger">Remove</button></form></td>
</tr>""" for d in watched) or \
        '<tr><td colspan="2">No watched domains yet.</td></tr>'
    check_html = ""
    if check is not None:
        reasons = "".join(f"<li>{esc(r)}</li>"
                          for r in check["reasons"]) or \
            "<li>No lookalike resemblance found.</li>"
        rdap = check["rdap"]
        check_html = f"""
<div class="card"><h3>Check: {esc(check['domain'])}</h3>
<p><strong>Lookalike findings</strong> (against your watched
list):</p><ul>{reasons}</ul>
<p><strong>Registration age:</strong> {esc(rdap['signal'])}
(registered: {esc(fmt_ts(rdap['registered_at']) if rdap['registered_at'] else 'unknown')},
age: {esc(rdap['age_days'] if rdap['age_days'] is not None else 'unknown')}
days, {'from cache' if rdap['cached'] else 'fresh lookup'}).</p>
<p class="muted">Warn-first: a lookalike name or a young domain is
a signal to slow down, never by itself a verdict or a block.</p>
</div>"""
    scan_html = ""
    if scan is not None:
        if scan:
            items = "".join(
                f"<li><strong>{esc(f['domain'])}</strong> resembles "
                f"{esc(f['watched'])}: "
                f"{esc('; '.join(f['reasons']))}</li>" for f in scan)
            scan_html = (f"<div class='card'><h3>DNS log scan</h3>"
                         f"<ul>{items}</ul></div>")
        else:
            scan_html = ("<div class='card'><h3>DNS log scan</h3>"
                         "<p>No lookalike domains found in the "
                         "recorded DNS queries.</p></div>")
    body = f"""
<div class="card"><h2>Scam watch — typosquats &amp; young domains
(Wave 4)</h2>
<p>{esc(msg)}</p>
<p>List the domains you care about (your bank, your email
provider). SentinelWall flags lookalikes — a letter changed,
homoglyph swaps like 0 for o, your brand riding as someone else's
subdomain — and can check a domain's real registration age via
RDAP.</p>
<table><tr><th>Watched domain</th><th></th></tr>{watched_rows}
</table>
<form method="post" action="/scamwatch/add">
<input type="text" name="domain" placeholder="paypal.com">
<button type="submit">Watch this domain</button></form>
<form method="post" action="/scamwatch/scan">
<button type="submit">Scan the DNS log for lookalikes</button>
</form></div>
<div class="card"><h2>Check one domain</h2>
<form method="post" action="/scamwatch/check">
<input type="text" name="domain" placeholder="paypa1-secure.example">
<button type="submit">Check domain</button></form>
<p class="muted">The RDAP lookup asks rdap.org for the domain's
registration record (cached for a week). Nothing else is sent.</p>
</div>
{check_html}{scan_html}"""
    return layout("Scam watch", body)


def _compliance_state() -> dict:
    clam = av_engine()
    feed_rows = CTX.feeds.feed_status()
    score, _notes = risk_score({"feeds": CTX.feeds, "store": CTX.store})
    return {
        "clamav": clam.available(),
        "clamav_sig_state": clam.signature_status()["state"],
        "feeds_current": sum(1 for r in feed_rows
                             if r["state"] == "current"),
        "feeds_total": len(feed_rows),
        "tcc_available": WATCH.current_grants() is not None,
        "firewall_state": enforcement.firewall_state()["state"],
        "dns_state": enforcement.dns_state()["state"],
        "vpn_state": CTX.vpn.status()["state"],
        "audit_entries": len(CTX.store.audit_log(limit=1000)),
        "device_enrolled": CTX.device is not None,
        "owner_signed_in": CTX.owner is not None,
        "quarantine_items": len(CTX.vault.items()),
        "alerts_total": len(CTX.store.alerts(limit=1000)),
        "risk_score": score,
    }


def page_compliance() -> bytes:
    snapshot = compliance_mod.build_snapshot(_compliance_state())
    sections = ""
    for framework in ("NIST CSF", "HIPAA"):
        rows = "".join(
            f"<tr><td>{esc(c['id'])}</td><td>{esc(c['title'])}</td>"
            f"<td><strong>{esc(c['status'])}</strong></td>"
            f"<td>{esc(c['evidence'])}</td></tr>"
            for c in snapshot["controls"]
            if c["framework"] == framework)
        sections += (f"<h3>{esc(framework)}</h3><table>"
                     f"<tr><th>Control</th><th>Title</th>"
                     f"<th>Status</th><th>Evidence (real device "
                     f"state)</th></tr>{rows}</table>")
    s = snapshot["summary"]
    body = f"""
<div class="card"><h2>Compliance snapshot (Wave 4)</h2>
<p>Generated {fmt_ts(snapshot['generated_at'])} from this device's
real state: <strong>{s['met']} met · {s['unmet']} unmet ·
{s['unknown']} unknown</strong>. Unmet items show as unmet — a
snapshot that flatters the device would be worthless.</p>
{sections}
<p><a href="/compliance/export.md">
<button type="button">Download snapshot (.md)</button></a></p>
<p class="muted">{esc(snapshot['disclaimer'])} Device identifiers
in the export are masked by default (DEC-07).</p></div>"""
    return layout("Compliance", body)


def page_dns() -> bytes:
    rows = "".join(
        f"<tr><td>{fmt_ts(e['ts'])}</td><td>{esc(e['domain'])}</td>"
        f"<td>{esc(e['verdict'])}</td><td>{esc(e['source'])}</td></tr>"
        for e in CTX.store.dns_entries())
    body = f"""<div class="card"><h2>DNS query log</h2>
<table><tr><th>Time</th><th>Domain</th><th>Verdict</th><th>Source</th>
</tr>{rows}</table>
<p class="muted">Empty until the sinkhole is running and answering
queries on this machine.</p></div>"""
    return layout("DNS log", body)


# ---------------------------------------------------------------------------
# DEC-10 pages: Plugin Center, Weekly report, Backup & restore
# ---------------------------------------------------------------------------
def page_plugins(msg: str = "") -> bytes:
    banner = _msg_html(msg)
    cards = ""
    for entry in plugins_mod.module_status(CTX.config):
        if entry["state"] == "active":
            badge = '<span class="badge badge-on">active</span>'
        elif entry["state"] == "off":
            badge = '<span class="badge badge-off">off</span>'
        else:
            badge = ('<span class="badge badge-warn">not '
                     'configured</span>')
        toggle_label = "Turn off" if entry["enabled"] else "Turn on"
        cards += f"""<div class="card"><h3>{esc(entry['title'])}
{badge}</h3>
<p>{esc(entry['detail'])}</p>
<p class="muted">Status: {esc(entry['reason'])}</p>
<form method="post" action="/plugins/toggle">
<input type="hidden" name="module" value="{esc(entry['id'])}">
<input type="hidden" name="enabled"
value="{'0' if entry['enabled'] else '1'}">
<button type="submit">{toggle_label}</button></form>
<p class="muted">Off is enforced by the server: this module's
pages and actions refuse while it is off — they are not merely
hidden from the menu.</p></div>"""
    body = f"""{banner}
<div class="card"><h2>Plugin Center</h2>
<p>Every module that actually exists in this build, with its
real status. A module can read <em>not configured</em> when the
feature itself is fine but its input is missing (for example
the honeypot importer before any Cowrie log exists) — the card
says which and why.</p></div>
{cards}"""
    return layout("Plugins", body)


def page_report(msg: str = "") -> bytes:
    banner = _msg_html(msg)
    report = reports_mod.build_weekly_report(
        CTX.config, CTX.store, vpn=CTX.vpn)
    schedule = reports_mod.DiagnosticsSchedule(CTX.config)
    sched = schedule.load()
    risk_pairs = [(e["day"], e["score"])
                  for e in report["risk_history"]]
    sev_pairs = [(k.title(), v)
                 for k, v in sorted(
                     report["alerts"]["by_severity"].items())]
    eng_pairs = sorted(report["alerts"]["by_engine"].items(),
                       key=lambda kv: -kv[1])
    dom_pairs = [(d, c) for d, c in
                 report["dns"]["top_blocked"]]
    vpn = report["vpn"]
    vpn_state = ("connected (fresh handshake verified)"
                 if vpn["state"] == "connected"
                 else vpn["state"])
    risk_html = (_bars(risk_pairs) if risk_pairs else
                 '<div class="empty">No risk snapshots yet. '
                 'The agent records one snapshot per day from '
                 'DEC-10 onward, so the trend is real history — '
                 'it is never back-filled.</div>')
    cadence_sel = "".join(
        f'<option value="{c}"'
        f'{" selected" if sched["cadence"] == c else ""}>'
        f'{c}</option>' for c in ("daily", "weekly"))
    last_run = (fmt_ts(sched["last_run"]) if sched["last_run"]
                else "never yet")
    body = f"""{banner}
<div class="card"><h2>Weekly Security Report</h2>
<p class="muted">{esc(fmt_ts(report['generated_at'] - 7 * 86400))} →
{esc(fmt_ts(report['generated_at']))} · generated from this
device's own records. Every number below is counted from the
store at render time — nothing is sampled or estimated.</p>
<table>
<tr><th>Alerts (7 days)</th><td>{report['alerts']['total']}
({report['alerts']['open']} open) · prior week
{report['alerts']['prior_total']}</td></tr>
<tr><th>DNS queries (7 days)</th><td>{report['dns']['total']}
· blocked {report['dns']['blocked']} · prior week
{report['dns']['prior_total']}</td></tr>
<tr><th>Quarantine actions (7 days)</th>
<td>{report['quarantine']['total']}</td></tr>
<tr><th>VPN</th><td>{esc(vpn_state)}</td></tr>
</table>
<h3>Alerts by severity</h3>{_bars(sev_pairs) or '<div class="empty">No alerts this week.</div>'}
<h3>Alerts by engine</h3>{_bars(eng_pairs) or '<div class="empty">No alerts this week.</div>'}
<h3>Top blocked domains</h3>{_bars(dom_pairs, 'blocked') or '<div class="empty">No blocked domains this week.</div>'}
<h3>Risk score history (daily snapshots)</h3>{risk_html}
<p><a href="/report/export.md">Download this report as
Markdown</a></p></div>
<div class="card"><h2>Diagnostics schedule</h2>
<p>The Diagnostics suite (all checks, including the EICAR test
and the VPN honesty check) can run on a schedule. Failures
raise one alert — never a stream of duplicates. Last scheduled
run: {esc(last_run)}.</p>
<form method="post" action="/report/schedule">
<label><input type="checkbox" name="enabled" value="1"
{' checked' if sched['enabled'] else ''}>
Run diagnostics on a schedule</label>
<label>Cadence <select name="cadence">{cadence_sel}</select>
</label>
<button type="submit">Save schedule</button></form>
<p class="muted">The agent runs the schedule; running
Diagnostics by hand on its page does not reset it.</p></div>"""
    return layout("Weekly report", body)


def page_backup(msg: str = "", report: dict | None = None) -> bytes:
    banner = _msg_html(msg)
    exports = sorted(p.name for p in
                     CTX.config.data_dir.glob(
                         "sentinelwall-backup-*.zip"))
    export_rows = "".join(
        f'<li><a href="/backup/download?name={esc(name)}">'
        f'{esc(name)}</a></li>' for name in exports)
    if not export_rows:
        export_rows = ('<li class="muted">No backups exported '
                       'yet.</li>')
    restored_html = ""
    if report is not None:
        restored_list = ", ".join(report["restored"]) or "nothing"
        skipped_list = ", ".join(report["skipped"]) or "none"
        notes_html = "".join(
            f"<p class='muted'>{esc(n)}</p>"
            for n in report["notes"])
        restored_html = (
            '<div class="card"><h3>Restore result</h3>'
            f"<p>Restored: {esc(restored_list)}.</p>"
            f"<p>Skipped (already present): "
            f"{esc(skipped_list)}.</p>" + notes_html + "</div>")
    body = f"""{banner}
<div class="card"><h2>Backup &amp; restore</h2>
<p>A backup is a zip of this install's record: enrollment
(device identity, token removed), policies, the alert / audit /
DNS database (device tokens blanked), settings, the quarantine
manifest, and VPN configuration <em>names and public
settings</em>.</p>
<p><strong>Secrets are excluded by design:</strong> the
abuse.ch feed key, every VPN configuration file and private
key, the device token, and the quarantined files themselves
never enter the archive. A backup is safe to store; restoring
it does not resurrect credentials — after a restore you
re-paste the feed key and re-import VPN configurations, and
the device re-enrolls for a fresh token.</p>
<form method="post" action="/backup/export">
<button type="submit">Export a backup now</button></form>
<h3>Backups on this machine</h3><ul>{export_rows}</ul></div>
<div class="card"><h2>Restore</h2>
<p>Restore only works into a <strong>fresh install</strong>
(no owner sign-in yet) — restoring over a live install is
refused, so a backup can never silently overwrite the record
of the machine you are standing in front of. Files that
already exist are skipped, never replaced.</p>
<form method="post" action="/backup/restore">
<label>Path to the backup zip on this machine
<input type="text" name="path" required></label>
<button type="submit">Restore from this backup</button>
</form></div>
{restored_html}"""
    return layout("Backup", body)


class Handler(BaseHTTPRequestHandler):
    def _send(self, body: bytes, code: int = 200) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location: str) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        self.end_headers()

    def _send_json(self, payload: dict, code: int = 200) -> None:
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_attachment(self, body: bytes, content_type: str,
                         filename: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type",
                         content_type + "; charset=utf-8"
                         if content_type.startswith("text")
                         else content_type)
        self.send_header("Content-Disposition",
                         f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if not CTX.setup_complete:
            # First run: every page leads back to the sign-in
            # screen — except Backup, whose restore flow exists
            # precisely for the pre-sign-in window.
            if path == "/backup":
                self._send(page_backup())
                return
            self._send(page_signin())
            return
        # DEC-10: server-side plugin enforcement on GET — a
        # disabled module's pages refuse with an explanation.
        module = _module_gate(path)
        if module is not None:
            self._send(_module_off_page(module))
            return
        if path == "/replay":
            params = {k: v[0] for k, v in
                      parse_qs(parsed.query).items()}
            self._send(page_replay(params))
            return
        if path == "/compliance/export.md":
            # DEC-07: exports are always masked.
            snapshot = compliance_mod.build_snapshot(
                _compliance_state())
            device = dict(CTX.device or {})
            device["ips_list"] = json.loads(device.get("ips") or "[]")
            body = compliance_mod.render_markdown(
                snapshot, device=device, mask=True).encode()
            self.send_response(200)
            self.send_header("Content-Type",
                             "text/markdown; charset=utf-8")
            self.send_header("Content-Disposition",
                             'attachment; filename="compliance-'
                             'snapshot.md"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/identity":
            # DEC-07 reveal path: the ONLY response that carries full
            # identifiers. The console serves 127.0.0.1 only, and the
            # default pages render masked values server-side.
            d = CTX.device or {}
            self._send_json({
                "device_id": d.get("device_id", ""),
                "mac": d.get("mac", ""),
                "ips": json.loads(d.get("ips") or "[]"),
            })
            return
        if path == "/vpn/handoff.txt":
            card = CTX.vpn.handoff_card()
            if not card["ok"]:
                self._send(page_vpn(
                    msg="The hand-off card is unavailable: "
                        + card["reason"]))
                return
            self._send_attachment(card["text"].encode(),
                                  "text/plain",
                                  "sentinelwall-handoff.txt")
            return
        if path == "/report/export.md":
            report = reports_mod.build_weekly_report(
                CTX.config, CTX.store, vpn=CTX.vpn)
            md = reports_mod.render_weekly_markdown(
                report, device=CTX.device)
            self._send_attachment(md.encode(), "text/markdown",
                                  "sentinelwall-weekly-report.md")
            return
        if path == "/backup/download":
            qs = {k: v[0] for k, v in
                  parse_qs(parsed.query).items()}
            name = Path(qs.get("name", "")).name
            target = CTX.config.data_dir / name
            if not (name.startswith("sentinelwall-backup-")
                    and name.endswith(".zip") and target.exists()):
                self._send(page_backup(
                    msg="That backup file is not on this machine."))
                return
            self._send_attachment(target.read_bytes(),
                                  "application/zip", name)
            return
        pages = {"/": page_dashboard, "/alerts": page_alerts,
                 "/quarantine": page_quarantine, "/policies": page_policies,
                 "/feeds": page_feeds, "/dns": page_dns, "/vpn": page_vpn,
                 "/diagnostics": page_diagnostics,
                 "/antivirus": page_antivirus,
                 "/enforcement": page_enforcement,
                 "/honeypot": page_honeypot,
                 "/copilot": page_copilot,
                 "/scamwatch": page_scamwatch,
                 "/compliance": page_compliance,
                 "/plugins": page_plugins,
                 "/report": page_report,
                 "/backup": page_backup,
                 "/settings": page_settings}
        fn = pages.get(path)
        self._send(fn() if fn else layout("Not found",
                                          '<div class="card">Not found.</div>'),
                   200 if fn else 404)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        # DEC-09 hardening: a malformed Content-Length used to raise
        # out of int() and kill the request with no response at
        # all; an oversized one would be read into memory whole.
        # Both now get a clean HTTP error.
        try:
            length = int(self.headers.get("Content-Length", 0))
        except (TypeError, ValueError):
            self._send(layout("Bad request",
                              '<div class="card">Malformed '
                              'Content-Length.</div>'), 400)
            return
        if length < 0 or length > MAX_POST_BYTES:
            self._send(layout("Request too large",
                              '<div class="card">That submission is '
                              'larger than this console accepts.</div>'),
                       413)
            return
        form = parse_qs(self.rfile.read(length).decode(
            "utf-8", "replace"))
        if path == "/welcome":
            try:
                CTX.complete_signin(form.get("name", [""])[0],
                                    form.get("email", [""])[0])
            except ValueError as exc:
                self._send(page_signin(str(exc)))
                return
            self._redirect("/")
            return
        if path == "/backup/restore":
            # DEC-10: restore is reachable BEFORE first sign-in —
            # that is its whole point (a fresh install receiving
            # a backup). restore_backup itself refuses unless the
            # install is fresh, so a live install cannot be
            # overwritten through here.
            try:
                outcome = backup_mod.restore_backup(
                    CTX.config, form.get("path", [""])[0].strip())
            except ValueError as exc:
                self._send(page_backup(msg=str(exc)))
                return
            self._send(page_backup(
                msg="Restore finished — see the result below. "
                    "Sign in to continue.",
                report=outcome))
            return
        if not CTX.setup_complete:
            self._redirect("/")
            return
        # DEC-10: server-side plugin enforcement on POST — a
        # disabled module's actions refuse too.
        module = _module_gate(path)
        if module is not None:
            self._send(_module_off_page(module))
            return
        if path == "/tour/dismiss":
            state = _ui_state()
            state["tour_dismissed"] = True
            _save_ui_state(state)
            self._redirect("/")
            return
        if path == "/plugins/toggle":
            settings = plugins_mod.PluginSettings(CTX.config)
            target = form.get("module", [""])[0]
            try:
                settings.set_enabled(
                    target,
                    form.get("enabled", ["0"])[0] == "1")
            except KeyError:
                self._send(page_plugins(msg="Unknown module."))
                return
            CTX.store.audit(
                CTX.device["device_id"] if CTX.device else "",
                "plugin_toggled",
                {"module": target,
                 "enabled": form.get("enabled", ["0"])[0] == "1"})
            title = plugins_mod.MODULES[target]["title"]
            state_txt = ("on" if form.get("enabled", ["0"])[0] == "1"
                         else "off")
            self._send(page_plugins(
                msg=f"{title} is now {state_txt}."))
            return
        if path == "/report/schedule":
            schedule = reports_mod.DiagnosticsSchedule(CTX.config)
            schedule.save(form.get("enabled", [""])[0] == "1",
                          form.get("cadence", ["daily"])[0])
            CTX.store.audit(
                CTX.device["device_id"] if CTX.device else "",
                "diagnostics_schedule_set", schedule.load())
            self._send(page_report(msg="Diagnostics schedule saved."))
            return
        if path == "/backup/export":
            try:
                result = backup_mod.export_backup(CTX.config)
            except Exception as exc:
                self._send(page_backup(
                    msg=f"Backup failed: {exc}"))
                return
            CTX.store.audit(
                CTX.device["device_id"] if CTX.device else "",
                "backup_exported", {"path": result["path"]})
            self._send(page_backup(
                msg="Backup exported: "
                    + result["path"].rsplit("/", 1)[-1]))
            return
        if path in ("/quarantine/restore", "/quarantine/delete"):
            item_id = form.get("id", [""])[0]
            try:
                if path.endswith("restore"):
                    CTX.vault.restore(item_id)
                else:
                    CTX.vault.secure_delete(item_id)
            except KeyError:
                pass
            self.send_response(303)
            self.send_header("Location", "/quarantine")
            self.end_headers()
            return
        if path == "/policies/add":
            text = form.get("rule", [""])[0]
            try:
                rule = parse_natural_rule(text)
                CTX.policies.rules.append(rule)
                CTX.policies.save(CTX.config.policies_path)
                CTX.store.audit("owner", "policy_rule_added",
                                {"rule": text})
                msg = f"Rule applied: {rule.action} {rule.target}."
            except PolicyParseError as exc:
                msg = f"Rule refused: {exc}"
            self._send(page_policies(msg))
            return
        if path.startswith("/vpn/"):
            self._vpn_post(path, form)
            return
        if path == "/diagnostics/run":
            record = diagnostics_mod.run_diagnostics(CTX.config,
                                                     CTX.store)
            self._send(page_diagnostics(record))
            return
        if path == "/antivirus/scan":
            pipeline = ScanPipeline(
                CTX.store, CTX.vault,
                HashChecker(CTX.feeds.load_hash_set()), av_engine(),
                CTX.device_id)
            watcher = FolderWatcher(pipeline, CTX.config.watch_folders)
            results = watcher.scan_once()
            CTX.store.audit("owner", "manual_scan_run",
                            {"files": len(results)})
            self._send(page_antivirus("Scan complete.", results))
            return
        if path == "/antivirus/update":
            result = av_engine().update_signatures()
            msg = ("Signatures updated." if result["ok"] else
                   f"Signature update did not complete: {result['reason']}")
            self._send(page_antivirus(msg))
            return
        if path == "/settings/key":
            try:
                CTX.feedkeys.save("abusech", form.get("abusech", [""])[0])
                CTX.feeds = FeedManager(
                    CTX.config.feeds_dir,
                    auth_key=CTX.feedkeys.get("abusech"))
                # Audit records the ACTION only — never the key value.
                CTX.store.audit("owner", "feed_key_saved",
                                {"key": "abusech"})
                msg = "abuse.ch Auth-Key saved. Use Fetch feeds now."
            except ValueError as exc:
                msg = f"Key not saved: {exc}"
            self._send(page_settings(msg))
            return
        if path == "/settings/key/clear":
            gone = CTX.feedkeys.clear("abusech")
            CTX.feeds = FeedManager(CTX.config.feeds_dir, auth_key=None)
            CTX.store.audit("owner", "feed_key_cleared",
                            {"key": "abusech", "existed": gone})
            self._send(page_settings(
                "Saved key removed." if gone else "No key was saved."))
            return
        if path == "/settings/fetch":
            results = CTX.feeds.fetch_all()
            self._send(page_settings("Fetch finished.", results))
            return
        if path == "/settings/sync":
            try:
                SyncSettings(CTX.config).save(
                    form.get("enabled", [""])[0] == "1",
                    form.get("endpoint", [""])[0])
                CTX.store.audit("owner", "sync_settings_saved",
                                {"enabled":
                                 form.get("enabled", [""])[0] == "1"})
                sync_msg = "Sync settings saved."
            except ValueError as exc:
                sync_msg = f"Not saved: {exc}"
            self._send(page_settings("", sync_msg=sync_msg))
            return
        if path == "/settings/sync/now":
            result = sync_now(CTX.config, CTX.store)
            self._send(page_settings(
                "", sync_msg=("Report sent." if result["sent"]
                              else result["reason"])))
            return
        if path == "/honeypot/path":
            try:
                cowrie_mod.CowrieConfig(CTX.config).set_log_path(
                    form.get("log_path", [""])[0])
                CTX.store.audit("owner", "cowrie_log_path_set", {})
                msg = "Log path saved."
            except ValueError as exc:
                msg = f"Path not saved: {exc}"
            self._send(page_honeypot(msg))
            return
        if path == "/copilot/check":
            watched = ScamWatch(CTX.config).watched()
            result = copilot_mod.analyze_message(
                form.get("message", [""])[0], watched_domains=watched)
            self._send(page_copilot(result))
            return
        if path == "/scamwatch/add":
            try:
                ScamWatch(CTX.config).add(form.get("domain", [""])[0])
                msg = "Domain added to the watch list."
            except ValueError as exc:
                msg = f"Not added: {exc}"
            self._send(page_scamwatch(msg))
            return
        if path == "/scamwatch/remove":
            ScamWatch(CTX.config).remove(form.get("domain", [""])[0])
            self._send(page_scamwatch("Domain removed."))
            return
        if path == "/scamwatch/check":
            from sentinelwall.scamwatch import lookalike_reasons
            watch = ScamWatch(CTX.config)
            domain = form.get("domain", [""])[0].strip().lower()
            reasons: list[str] = []
            for watched in watch.watched():
                reasons.extend(
                    f"{watched}: {r}"
                    for r in lookalike_reasons(domain, watched))
            check = {"domain": domain, "reasons": reasons,
                     "rdap": watch.rdap_signal(domain)}
            self._send(page_scamwatch("", check=check))
            return
        if path == "/scamwatch/scan":
            watch = ScamWatch(CTX.config)
            domains = {e["domain"] for e in
                       CTX.store.dns_entries(limit=1000)}
            findings = watch.scan_domains(sorted(domains))
            open_titles = {a["title"] for a in CTX.store.alerts()
                           if a["status"] == "open"}
            for f in findings:
                title = f"Lookalike domain queried: {f['domain']}"
                if title not in open_titles:
                    CTX.store.alert(
                        CTX.device_id, "high", "scam-watch", title,
                        f"A DNS query went to {f['domain']}, which "
                        f"resembles {f['watched']} — a domain on "
                        "your watch list. This is a warning signal, "
                        "not proof: check which app made the query "
                        "before trusting that site.",
                        f["reasons"] + [f"Watched: {f['watched']}"])
            self._send(page_scamwatch(
                "DNS log scan finished.", scan=findings))
            return
        if path == "/honeypot/import":
            result = cowrie_mod.import_new(CTX.config, CTX.store,
                                           CTX.device_id)
            if result["ok"]:
                msg = (f"Imported {result['lines']} new line(s): "
                       f"{result['alerts']} alert(s), "
                       f"{result['events']} event(s), "
                       f"{result['skipped']} unreadable line(s) "
                       "skipped.")
            else:
                msg = f"Nothing imported: {result['reason']}"
            self._send(page_honeypot(msg))
            return
        self._send(layout("Not found", '<div class="card">Not found.</div>'), 404)

    def _vpn_post(self, path: str, form: dict) -> None:
        name = form.get("name", [""])[0]
        if path == "/vpn/import":
            try:
                result = CTX.vpn.import_config(
                    name, form.get("conf", [""])[0])
                msg = (f"Imported {result['name']} "
                       f"(server {result['endpoint']}).")
            except ValueError as exc:
                msg = f"Import refused: {exc}"
            self._send(page_vpn(msg))
            return
        if path in ("/vpn/connect", "/vpn/disconnect"):
            verb = "connect" if path.endswith("connect") else "disconnect"
            result = getattr(CTX.vpn, verb)(name)
            if result["ok"]:
                msg = f"{verb.capitalize()} command succeeded for {name}."
            else:
                msg = f"{verb.capitalize()} did not complete: " \
                      f"{result['reason']}"
                if result.get("command"):
                    where = ("in an elevated Command Prompt"
                             if ON_WINDOWS else "in Terminal")
                    msg += f" Admin step: run `{result['command']}` " \
                           f"{where}."
            self._send(page_vpn(msg))
            return
        if path == "/vpn/remove":
            gone = CTX.vpn.remove_config(name)
            self._send(page_vpn(
                f"Removed {name}." if gone else f"No configuration "
                f"named {name}."))
            return
        if path == "/vpn/keypair":
            result = CTX.vpn.generate_keypair()
            msg = ("New keypair generated. Public key: "
                   f"{result['public_key']}" if result["ok"] else
                   f"Keypair not generated: {result['reason']}")
            self._send(page_vpn(msg))
            return
        if path == "/vpn/killswitch":
            iface = form.get("interface", ["wg0"])[0] or "wg0"
            preview = CTX.vpn.kill_switch_preview(name, iface)
            if preview["ok"]:
                verify = preview.get("verify", {})
                extra = ("<h3>Kill-switch rules (preview — dry run, "
                         "nothing loaded)</h3><pre>" +
                         esc(preview["rules"]) + "</pre>"
                         f"<p class='muted'>{esc(preview['reason'])} "
                         + esc(preview.get(
                             "note",
                             "Loading rules into pf is an admin step "
                             "on the Mac install.")) + "</p>"
                         f"<p>Read-back now: <strong>"
                         f"{esc(verify.get('state', ''))}</strong> — "
                         f"{esc(verify.get('detail', ''))}</p>"
                         f"<form method='post' "
                         f"action='/vpn/killswitch/apply'>"
                         f"<input type='hidden' name='name' "
                         f"value='{esc(name)}'>"
                         f"<input type='hidden' name='interface' "
                         f"value='{esc(iface)}'>"
                         f"<button type='submit'>Apply kill switch "
                         f"(admin step)</button></form>")
                self._send(page_vpn("", extra))
            else:
                self._send(page_vpn(preview["reason"]))
            return
        if path == "/vpn/killswitch/apply":
            iface = form.get("interface", ["wg0"])[0] or "wg0"
            try:
                result = CTX.vpn.kill_switch_apply(name, iface)
            except ValueError as exc:
                self._send(page_vpn(f"Kill switch refused: {exc}"))
                return
            if not result["ok"]:
                self._send(page_vpn(result["reason"]))
                return
            verify = result.get("verify", {})
            if result["applied"]:
                outcome = ("Kill-switch rules loaded, and the "
                           "read-back below confirms what pf is "
                           "actually enforcing.")
            elif result.get("admin_command"):
                outcome = ("The rules were not loaded — loading "
                           "needs administrator rights. Run this "
                           "exact command in Terminal, then preview "
                           f"again to verify: "
                           f"<code>{esc(result['admin_command'])}"
                           "</code>")
            else:
                outcome = esc(result.get("reason", ""))
            off = ""
            if not ON_WINDOWS:
                off = (f"<p class='muted'>To turn the kill switch "
                       f"off later, reload the policy anchor: "
                       f"<code>{esc(CTX.vpn.kill_switch_off_command())}"
                       "</code></p>")
            extra = ("<h3>Kill-switch apply</h3><pre>" +
                     esc(result["rules"]) + "</pre>"
                     f"<p>{outcome}</p>"
                     f"<p>Verification (read back from pf): "
                     f"<strong>{esc(verify.get('state', ''))}"
                     f"</strong> — {esc(verify.get('detail', ''))}"
                     f"</p>{off}")
            self._send(page_vpn("", extra))
            return
        if path == "/vpn/autoconnect":
            enabled = form.get("enabled", [""])[0] == "1"
            try:
                settings = CTX.vpn.set_autoconnect(
                    enabled, form.get("config", [""])[0] or None)
                msg = ("Auto-connect saved: "
                       + ("on for “" + settings["config"] + "”."
                          if settings["enabled"] else "off."))
            except ValueError as exc:
                msg = f"Auto-connect not saved: {exc}"
            self._send(page_vpn(msg))
            return
        if path == "/vpn/peer/add":
            try:
                CTX.vpn.add_peer(form.get("config", [""])[0],
                                 form.get("public_key", [""])[0],
                                 form.get("allowed_ips", [""])[0],
                                 form.get("endpoint", [""])[0])
            except ValueError as exc:
                self._send(page_vpn(f"Peer not added: {exc}"))
                return
            self._send(page_vpn("Peer added."))
            return
        if path == "/vpn/peer/remove":
            try:
                CTX.vpn.remove_peer(form.get("config", [""])[0],
                                    form.get("public_key", [""])[0])
            except ValueError as exc:
                self._send(page_vpn(f"Peer not removed: {exc}"))
                return
            self._send(page_vpn("Peer removed."))
            return
        if path == "/vpn/peerpair":
            port_raw = form.get("listen_port", [""])[0]
            try:
                port = int(port_raw) if port_raw else 51820
                pair = CTX.vpn.generate_peer_pair(
                    form.get("peer_name", [""])[0],
                    peer_public_key=form.get(
                        "peer_public_key", [""])[0] or None,
                    peer_endpoint=form.get(
                        "peer_endpoint", [""])[0] or None,
                    local_endpoint=form.get(
                        "local_endpoint", [""])[0] or None,
                    listen_port=port)
            except ValueError as exc:
                self._send(page_vpn(f"Tunnel pair refused: {exc}"))
                return
            if pair["ok"]:
                self._send(page_vpn(
                    f"Tunnel pair “{pair['name']}” generated — the "
                    "hand-off text is in the device-to-device card "
                    "below.", pair=pair))
            else:
                self._send(page_vpn(
                    f"Tunnel pair not generated: {pair['reason']}",
                    pair=pair))
            return
        if path == "/vpn/peerpair/complete":
            try:
                result = CTX.vpn.complete_peer_config(
                    name, form.get("conf", [""])[0])
            except ValueError as exc:
                self._send(page_vpn(f"Completion refused: {exc}"))
                return
            if result.get("ok", True):
                msg = (f"Peer configuration completed and imported "
                       f"as {result['name']} — this machine's own "
                       "private key was inserted locally.")
            else:
                msg = (f"Completion did not finish: "
                       f"{result['reason']}")
            self._send(page_vpn(msg))
            return
        if path == "/vpn/peerkey":
            try:
                result = CTX.vpn.set_peer_public_key(
                    name, form.get("public_key", [""])[0])
                msg = (f"Peer public key set for {result['name']} — "
                       "the pair can now handshake once both sides "
                       "are running.")
            except ValueError as exc:
                msg = f"Peer key not set: {exc}"
            self._send(page_vpn(msg))
            return
        if path == "/vpn/mode":
            try:
                result = CTX.vpn.set_tunnel_mode(
                    name, form.get("mode", [""])[0])
                msg = (f"{name} is now in {result['mode']}-tunnel "
                       f"mode (AllowedIPs {result['allowed_ips']})."
                       if result["changed"] else
                       f"{name} was already in {result['mode']}-"
                       "tunnel mode.")
            except ValueError as exc:
                msg = f"Mode not changed: {exc}"
            self._send(page_vpn(msg))
            return
        self._send(layout("Not found",
                          '<div class="card">Not found.</div>'), 404)

    def log_message(self, *args) -> None:
        pass


def main() -> int:
    parser = argparse.ArgumentParser(description="SentinelWall UTM console")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"SentinelWall UTM console: http://127.0.0.1:{args.port}")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
