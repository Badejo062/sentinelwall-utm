"""Copilot (Wave 4) — plain-English help that proposes, never acts.

Two parts, both rule-based and honest about it:

1. Alert explanations: for each engine, a "what this means" line
   and suggested next actions. The copilot PROPOSES only — it never
   executes anything, changes a rule, or touches a file. The owner
   decides; the console's existing buttons are how actions happen.

2. "Check this message": the owner pastes an email (headers and/or
   body) and gets pattern-based findings — sender vs reply-to
   domain mismatch, link destinations that do not match their
   visible text, urgency/money phrases, lookalike sender domains.
   Honesty line, shown with every result: this analyzes ONLY what
   was pasted, on this machine, with patterns — it cannot see the
   real message, its true routing, or the sender's intent, and
   "no red flags found" is never a guarantee of safety.
"""

from __future__ import annotations

import re

HONESTY_LINE = (
    "This check analyzes only the text you pasted, on this machine, "
    "with pattern rules — not a machine-learning model, and it "
    "cannot see the real message or its routing. Finding no red "
    "flags is NOT a guarantee that a message is safe.")

# ---------------------------------------------------------------------------
# 1. Alert explanations (propose-only)
# ---------------------------------------------------------------------------

_ENGINE_HELP = {
    "rat-guard": (
        "A remote-access tool — the kind used in screen-share scams — "
        "is active on this machine.",
        ["If you did not start a support session yourself, disconnect "
         "from the network now.",
         "Do not let anyone who contacted you first direct you to "
         "install or open this tool.",
         "Check the Quarantine page for its installer, and review "
         "recent permission grants on the Dashboard."]),
    "tcc-watch": (
        "An app gained a sensitive macOS permission (screen "
        "recording, accessibility, or full disk access).",
        ["If you did not just approve this in System Settings, revoke "
         "it: System Settings → Privacy & Security.",
         "Screen-share scams only work after this grant exists — "
         "treat an unexpected grant as urgent."]),
    "consentstore-watch": (
        "An app gained a sensitive Windows permission (camera, "
        "microphone, location, or screen capture) in the "
        "ConsentStore records.",
        ["If you did not just approve this in Settings, revoke it: "
         "Settings → Privacy & security → App permissions.",
         "Remote-access scams ask for exactly these permissions — "
         "treat an unexpected grant as urgent."]),
    "ids": (
        "Network behaviour matched an intrusion-detection pattern.",
        ["Note which process and destination the evidence names.",
         "If the process is unfamiliar, keep the machine offline "
         "until you have reviewed the Alerts and Replay pages."]),
    "hash": (
        "A file's fingerprint matches a known-malicious hash from "
        "the threat feeds.",
        ["Leave the file in quarantine unless you are certain it is "
         "a false alarm.",
         "Think about where the file came from; warn the sender if "
         "it arrived by email or message."]),
    "pdf-structure": (
        "A PDF carries active content patterns used by malicious "
        "documents.",
        ["Do not open the PDF, especially not the copy in Downloads.",
         "If you were expecting a document, ask the sender to "
         "re-send it through a channel you can verify."]),
    "clamav": (
        "ClamAV's signature engine matched this file.",
        ["Leave the file quarantined.",
         "Run a full watched-folder scan from the Antivirus page."]),
    "honeypot": (
        "Something probed the Cowrie decoy server.",
        ["A honeypot hit means probing reached this network; the "
         "decoy absorbed it.",
         "Review the Replay page for what the session tried."]),
    "dns": (
        "A DNS query matched a blocklist or policy.",
        ["The sinkhole already refused the lookup; no action is "
         "needed unless the querying app is unfamiliar."]),
}

_FALLBACK_HELP = (
    "An engine produced this alert with the evidence listed below.",
    ["Review the evidence lines; they are the facts this verdict "
     "rests on.",
     "Use Replay to see what happened around the same time."])


def explain_alert(alert: dict) -> dict:
    """Plain-English meaning + suggested actions for one alert.
    Propose-only: this function reads, it never acts."""
    meaning, actions = _ENGINE_HELP.get(alert.get("engine", ""),
                                        _FALLBACK_HELP)
    return {"meaning": meaning, "actions": list(actions),
            "note": "Suggestions only — the copilot never takes "
                    "action itself. You decide."}


# ---------------------------------------------------------------------------
# 2. Check this message
# ---------------------------------------------------------------------------

URGENCY_PHRASES = [
    "urgent", "immediately", "act now", "act immediately",
    "within 24 hours", "account suspended", "account will be closed",
    "verify your account", "confirm your password",
    "password expires", "unusual activity", "suspicious activity",
    "gift card", "wire transfer", "send money", "payment required",
    "refund pending", "you have won", "lottery", "prize",
    "social security", "bank account details", "click the link",
    "click here to verify", "limited time", "final notice",
    "arrest warrant", "legal action will be taken",
]

_EMAIL_RE = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
_ANCHOR_RE = re.compile(
    r"<a\s[^>]*href=[\"'](https?://[^\"']+)[\"'][^>]*>([^<]+)</a>",
    re.IGNORECASE)
_DOMAINISH_RE = re.compile(r"^[\w-]+(?:\.[\w-]+)+$")


def _domain_of(url: str) -> str:
    host = url.split("://", 1)[-1].split("/")[0].split(":")[0]
    return host.lower()


def _header(text: str, name: str) -> str | None:
    m = re.search(rf"^{name}:\s*(.+)$", text, re.IGNORECASE | re.M)
    return m.group(1).strip() if m else None


def _email_domain(header_value: str | None) -> str | None:
    if not header_value:
        return None
    m = _EMAIL_RE.search(header_value)
    return m.group(1).lower() if m else None


def analyze_message(text: str, watched_domains: list[str] | None = None) -> dict:
    """Pattern-check a pasted message. Returns findings + verdict.
    Pure function of the pasted text (plus optional watched domains
    for lookalike checks via sentinelwall.scamwatch)."""
    findings: list[dict] = []
    text = text or ""
    lower = text.lower()

    from_domain = _email_domain(_header(text, "From"))
    reply_domain = _email_domain(_header(text, "Reply-To"))
    return_domain = _email_domain(_header(text, "Return-Path"))

    if from_domain and reply_domain and reply_domain != from_domain:
        findings.append({
            "check": "Reply-To mismatch", "severity": "high",
            "detail": f"The message claims to be from {from_domain} "
                      f"but replies go to {reply_domain}. Legitimate "
                      "organisations rarely split these."})
    if from_domain and return_domain and return_domain != from_domain:
        findings.append({
            "check": "Return-Path mismatch", "severity": "medium",
            "detail": f"Return-Path domain {return_domain} differs "
                      f"from the From domain {from_domain}."})

    for href, label in _ANCHOR_RE.findall(text):
        label = label.strip()
        if _DOMAINISH_RE.match(label):
            link_domain = _domain_of(href)
            if link_domain != label.lower() and \
                    not link_domain.endswith("." + label.lower()):
                findings.append({
                    "check": "Link text does not match destination",
                    "severity": "high",
                    "detail": f"The link reads {label} but actually "
                              f"goes to {link_domain}."})

    urls = _URL_RE.findall(text)
    url_domains = sorted({_domain_of(u) for u in urls})
    if from_domain and url_domains:
        unrelated = [d for d in url_domains
                     if d != from_domain
                     and not d.endswith("." + from_domain)
                     and not from_domain.endswith("." + d)]
        if unrelated:
            findings.append({
                "check": "Links leave the sender's domain",
                "severity": "medium",
                "detail": f"Sender is {from_domain}; link(s) go to "
                          f"{', '.join(unrelated)}. Not proof of a "
                          "scam — newsletters use trackers — but "
                          "combined with other signs it matters."})

    hits = [p for p in URGENCY_PHRASES if p in lower]
    if hits:
        findings.append({
            "check": "Urgency / money language", "severity": "medium",
            "detail": f"Phrases found: {', '.join(sorted(set(hits)))}. "
                      "Pressure language is the engine of most "
                      "email scams."})

    if watched_domains and from_domain:
        from .scamwatch import lookalike_reasons
        for watched in watched_domains:
            reasons = lookalike_reasons(from_domain, watched)
            if reasons:
                findings.append({
                    "check": "Sender domain looks like a watched brand",
                    "severity": "high",
                    "detail": f"From domain {from_domain} resembles "
                              f"{watched}: {'; '.join(reasons)}."})

    score = sum({"high": 3, "medium": 1}.get(f["severity"], 0)
                for f in findings)
    if score >= 3:
        verdict = ("High risk — treat this message as a scam until "
                   "you have verified the sender through a channel "
                   "you chose (their real website or a number you "
                   "already trust). Do not click its links.")
    elif score >= 1:
        verdict = ("Be careful — this message has signs worth a "
                   "second look. Verify anything it asks for through "
                   "a channel you chose, not the message's links.")
    else:
        verdict = ("No red flags found in what you pasted. That is "
                   "not a safety guarantee — stay careful with "
                   "anything asking for money, passwords, or installs.")
    return {"verdict": verdict, "score": score, "findings": findings,
            "honesty": HONESTY_LINE}
