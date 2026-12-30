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
from sentinelwall.vpn import ADMIN_NOTE, ADMIN_NOTE_WINDOWS, VpnManager  # noqa: E402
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


def av_engine():
    return sw_platform.av_engine()

CSS = """
body { font-family: -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif;
       margin: 0; background: #0b1f3a; color: #14213d; }
.wrap { max-width: 980px; margin: 0 auto; padding: 20px; }
header.brand { color: #fff; padding: 28px 0 8px; }
header.brand h1 { margin: 0; font-size: 30px; letter-spacing: .5px; }
header.brand .full { color: #c8963e; font-size: 15px; letter-spacing: 2px;
                     text-transform: uppercase; margin-top: 2px; }
nav a { color: #9fd8d2; margin-right: 16px; text-decoration: none; }
nav a:hover { text-decoration: underline; }
.card { background: #fff; border-radius: 10px; padding: 18px 20px;
        margin: 14px 0; box-shadow: 0 2px 8px rgba(0,0,0,.25); }
.sev-critical { border-left: 6px solid #b00020; }
.sev-high { border-left: 6px solid #e65100; }
.sev-medium { border-left: 6px solid #c8963e; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #ddd;
         font-size: 14px; vertical-align: top; }
code { background: #eef; padding: 1px 4px; border-radius: 3px; }
button { background: #0f766e; color: #fff; border: 0; border-radius: 6px;
         padding: 7px 14px; cursor: pointer; margin-right: 8px; }
button.danger { background: #b00020; }
input[type=text], input[type=email] { padding: 7px; width: 420px;
         max-width: 90%; display: block; margin: 8px 0; }
label { font-size: 14px; font-weight: 600; }
.muted { color: #666; font-size: 13px; }
.score { font-size: 42px; font-weight: 700; color: #0f766e; }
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
        nav_html = """<nav><a href="/">Dashboard</a><a href="/alerts">Alerts</a>
<a href="/quarantine">Quarantine</a><a href="/policies">Policies</a>
<a href="/feeds">Feeds</a><a href="/dns">DNS log</a>
<a href="/vpn">VPN</a><a href="/antivirus">Antivirus</a>
<a href="/enforcement">Enforcement</a>
<a href="/honeypot">Honeypot</a><a href="/replay">Replay</a>
<a href="/copilot">Copilot</a><a href="/scamwatch">Scam watch</a>
<a href="/compliance">Compliance</a>
<a href="/settings">Settings</a></nav>"""
    page = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>{esc(title)} — {esc(PRODUCT_NAME)}</title><style>{CSS}</style></head>
<body><div class="wrap">
<header class="brand"><h1>{esc(PRODUCT_NAME)}</h1>
<div class="full">{esc(PRODUCT_FULL)}</div></header>
{nav_html}
{body}</div></body></html>"""
    return page.encode()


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
on this computer only (127.0.0.1).</p></div>"""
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


def page_vpn(msg: str = "", extra: str = "") -> bytes:
    admin_note = ADMIN_NOTE_WINDOWS if ON_WINDOWS else ADMIN_NOTE
    status = CTX.vpn.status()
    tools = status["tools"]
    tools_txt = ("installed" if tools["installed"] else
                 "not installed — install WireGuard to use the VPN; "
                 "nothing is simulated in its place")
    rows = ""
    for cfg in status["configs"]:
        rows += f"""
<tr><td>{esc(cfg['name'])}</td><td>{esc(cfg['endpoint'])}</td>
<td>{esc(cfg['allowed_ips'])}</td>
<td><form method="post" action="/vpn/connect" style="display:inline">
<input type="hidden" name="name" value="{esc(cfg['name'])}">
<button type="submit">Connect</button></form>
<form method="post" action="/vpn/disconnect" style="display:inline">
<input type="hidden" name="name" value="{esc(cfg['name'])}">
<button type="submit">Disconnect</button></form>
<form method="post" action="/vpn/killswitch" style="display:inline">
<input type="hidden" name="name" value="{esc(cfg['name'])}">
<input type="text" name="interface" value="wg0" size="6"
 title="Tunnel interface (wg0 on Linux, utunN on macOS — see wg show)">
<button type="submit">Kill-switch preview</button></form>
<form method="post" action="/vpn/remove" style="display:inline">
<input type="hidden" name="name" value="{esc(cfg['name'])}">
<button type="submit" class="danger">Remove</button></form></td></tr>"""
    if not rows:
        rows = ('<tr><td colspan="4">No configurations imported yet. '
                'Import a WireGuard .conf below.</td></tr>')
    pubkey = status["client_public_key"]
    pubkey_html = (f"<code>{esc(pubkey)}</code>" if pubkey else
                   "none generated yet")
    body = f"""
<div class="card"><h2>VPN — WireGuard tunnel (DEC-06)</h2>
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
<div class="card"><h2>Imported configurations</h2>
<table><tr><th>Name</th><th>Server (endpoint)</th><th>Allowed IPs</th>
<th>Actions</th></tr>{rows}</table>
{extra}</div>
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
    return layout("VPN", body)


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
— it goes live only on your explicit go-ahead.</p></div>"""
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

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if not CTX.setup_complete:
            # First run: every page leads back to the sign-in screen.
            self._send(page_signin())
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
        pages = {"/": page_dashboard, "/alerts": page_alerts,
                 "/quarantine": page_quarantine, "/policies": page_policies,
                 "/feeds": page_feeds, "/dns": page_dns, "/vpn": page_vpn,
                 "/antivirus": page_antivirus,
                 "/enforcement": page_enforcement,
                 "/honeypot": page_honeypot,
                 "/copilot": page_copilot,
                 "/scamwatch": page_scamwatch,
                 "/compliance": page_compliance,
                 "/settings": page_settings}
        fn = pages.get(path)
        self._send(fn() if fn else layout("Not found",
                                          '<div class="card">Not found.</div>'),
                   200 if fn else 404)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        if path == "/welcome":
            try:
                CTX.complete_signin(form.get("name", [""])[0],
                                    form.get("email", [""])[0])
            except ValueError as exc:
                self._send(page_signin(str(exc)))
                return
            self._redirect("/")
            return
        if not CTX.setup_complete:
            self._redirect("/")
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
                extra = ("<h3>Kill-switch rules (preview — dry run, "
                         "nothing loaded)</h3><pre>" +
                         esc(preview["rules"]) + "</pre>"
                         f"<p class='muted'>{esc(preview['reason'])} "
                         + esc(preview.get(
                             "note",
                             "Loading rules into pf is an admin step "
                             "on the Mac install.")) + "</p>")
                self._send(page_vpn("", extra))
            else:
                self._send(page_vpn(preview["reason"]))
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
