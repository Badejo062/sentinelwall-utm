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
from sentinelwall.agent import risk_score  # noqa: E402
from sentinelwall.av import ClamAv  # noqa: E402
from sentinelwall.config import Config  # noqa: E402
from sentinelwall import firstrun  # noqa: E402
from sentinelwall.enrollment import enroll  # noqa: E402
from sentinelwall.feeds import FeedManager  # noqa: E402
from sentinelwall.policy import PolicySet, parse_natural_rule, PolicyParseError  # noqa: E402
from sentinelwall.quarantine import Vault  # noqa: E402
from sentinelwall.store import Store  # noqa: E402
from sentinelwall import tcc  # noqa: E402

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
        self.feeds = FeedManager(self.config.feeds_dir)
        self.vault = Vault(self.config.vault_dir, self.store)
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
<a href="/feeds">Feeds</a><a href="/dns">DNS log</a></nav>"""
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


def page_dashboard() -> bytes:
    d = CTX.device
    ips = ", ".join(json.loads(d["ips"] or "[]"))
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
<tr><th>Device ID</th><td><code>{esc(d['device_id'])}</code></td></tr>
<tr><th>MAC address</th><td><code>{esc(d['mac'])}</code></td></tr>
<tr><th>IP addresses</th><td>{esc(ips)}</td></tr>
<tr><th>Enrolled</th><td>{fmt_ts(d['enrolled_at'])}</td></tr>
<tr><th>ClamAV</th><td>{esc(ClamAv().status())}</td></tr>
<tr><th>Permission (TCC) watch</th><td>{esc(tcc.status())}</td></tr>
</table></div>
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
        rows.append(f"""
<div class="card sev-{esc(a['severity'])}">
<strong>{esc(a['title'])}</strong>
<span class="muted">· {esc(a['severity'])} · {esc(a['engine'])} ·
{fmt_ts(a['ts'])}</span>
<p>{esc(a['explanation'])}</p>
<ul>{ev}</ul></div>""")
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
<input type="text" name="rule" placeholder="block facebook.com on this mac">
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

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if not CTX.setup_complete:
            # First run: every page leads back to the sign-in screen.
            self._send(page_signin())
            return
        pages = {"/": page_dashboard, "/alerts": page_alerts,
                 "/quarantine": page_quarantine, "/policies": page_policies,
                 "/feeds": page_feeds, "/dns": page_dns}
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
        self._send(layout("Not found", '<div class="card">Not found.</div>'), 404)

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
