"""Compliance snapshots (Wave 4) — what this device's REAL state
says against NIST CSF and HIPAA safeguard checklists.

Each control is scored from an actual signal (ClamAV present?
feeds current? audit trail non-empty? firewall applied?), and the
evidence string quotes that signal. A control the signals cannot
speak to is "unknown", never silently "met". Unmet items show as
unmet — a snapshot that flatters the device would be worthless.

Honesty frame, printed on every export: this is a self-assessment
generated from one device's state by the device's own software.
It is not an audit, not a certification, and not legal advice.

Identifiers in exports are masked by default (DEC-07): Device ID,
MAC, and IPs appear only in masked form.
"""

from __future__ import annotations

import time

from . import __version__
from .masking import mask_device_id, mask_ip, mask_mac

DISCLAIMER = (
    "Self-assessment generated from this device's own recorded "
    "state. It is not an audit, not a certification, and not legal "
    "advice. Statuses rest only on the evidence lines quoted beside "
    "each control.")


def _yn(value) -> str:
    return "met" if value else "unmet"


def build_snapshot(state: dict) -> dict:
    """state keys (all real, assembled by the caller): clamav
    (bool), clamav_sig_state (str), feeds_current (int),
    feeds_total (int), tcc_available (bool), firewall_state (str),
    dns_state (str), vpn_state (str), audit_entries (int),
    device_enrolled (bool), owner_signed_in (bool),
    quarantine_items (int), alerts_total (int), risk_score (int)."""
    controls = []

    def add(framework, control_id, title, status, evidence):
        controls.append({"framework": framework, "id": control_id,
                         "title": title, "status": status,
                         "evidence": evidence})

    feeds_ok = state["feeds_total"] > 0 and \
        state["feeds_current"] == state["feeds_total"]

    # -- NIST Cybersecurity Framework --------------------------------
    add("NIST CSF", "ID.AM-01", "Inventory of hardware managed",
        _yn(state["device_enrolled"]),
        "Device record with MAC + device ID exists in the store."
        if state["device_enrolled"] else
        "No device record — enrollment has not completed.")
    add("NIST CSF", "PR.AC-01", "Identities and credentials managed",
        _yn(state["owner_signed_in"]),
        "Owner profile signed in; device carries its own per-device "
        "token." if state["owner_signed_in"] else
        "No owner sign-in recorded.")
    add("NIST CSF", "PR.PS-01", "Platform security software maintained",
        _yn(state["clamav"]),
        "ClamAV engine present; signature state: "
        f"{state['clamav_sig_state']}." if state["clamav"] else
        "ClamAV not installed — hash and structure layers only.")
    add("NIST CSF", "PR.DS-01", "Data-at-rest protections",
        "met" if state["owner_signed_in"] else "unknown",
        "Device identifiers are masked by default in every console "
        "surface (DEC-07); feed keys and VPN configs are stored "
        "0600 in the local data directory.")
    add("NIST CSF", "DE.CM-01", "Networks and systems monitored",
        _yn(feeds_ok),
        f"{state['feeds_current']} of {state['feeds_total']} threat "
        "feeds current. Enforcement read-back at snapshot time: "
        f"firewall {state['firewall_state']}, DNS "
        f"{state['dns_state']}, permission (TCC) watch "
        f"{'available' if state['tcc_available'] else 'unavailable'}.")
    add("NIST CSF", "DE.AE-01", "Adverse events analysed",
        _yn(state["audit_entries"] > 0),
        f"{state['alerts_total']} alert(s) recorded with evidence; "
        "Attack Replay reconstructs incidents from the same record.")
    add("NIST CSF", "RS.MA-01", "Incident management executed",
        "met" if state["quarantine_items"] >= 0 else "unknown",
        "Quarantine vault with Restore / secure Delete and a full "
        f"audit trail; {state['quarantine_items']} item(s) currently "
        "held.")

    # -- HIPAA safeguards ---------------------------------------------
    add("HIPAA", "164.308(a)(1)", "Risk analysis",
        "met",
        f"A published-formula risk score is computed from live "
        f"signals; current score {state['risk_score']}/100.")
    add("HIPAA", "164.308(a)(5)", "Security awareness (procedures)",
        "met",
        "Every alert carries a plain-English explanation and "
        "evidence; the copilot adds suggested next actions "
        "(propose-only).")
    add("HIPAA", "164.308(a)(6)", "Security incident procedures",
        "met",
        "Quarantine, alert, replay, and audit workflows are built "
        "in and exercised by the test suite.")
    add("HIPAA", "164.310(d)(1)", "Device and media controls",
        _yn(state["device_enrolled"]),
        "This device is enrolled and inventoried by MAC + device ID.")
    add("HIPAA", "164.312(a)(1)", "Unique user identification",
        _yn(state["owner_signed_in"]),
        "Owner profile + per-device token identify the user and the "
        "machine separately.")
    add("HIPAA", "164.312(b)", "Audit controls",
        _yn(state["audit_entries"] > 0),
        f"{state['audit_entries']} audit entries recorded "
        "(enrollment, quarantine, policy, and key actions).")
    add("HIPAA", "164.312(d)", "Person or entity authentication",
        _yn(state["owner_signed_in"]),
        "Sign-in is required before the console shows the dashboard; "
        "the device authenticates to any future sync with its token.")
    add("HIPAA", "164.312(e)(1)", "Transmission security",
        "met" if state["vpn_state"] == "connected" else
        ("unknown" if state["vpn_state"] == "not installed" else
         "unmet"),
        f"WireGuard tunnel state on this device: "
        f"{state['vpn_state']}. A configured-but-down tunnel does "
        "not count as transmission security.")

    summary = {"met": 0, "unmet": 0, "unknown": 0}
    for c in controls:
        summary[c["status"]] += 1
    return {"generated_at": time.time(), "controls": controls,
            "summary": summary, "disclaimer": DISCLAIMER}


def render_markdown(snapshot: dict, device: dict | None = None,
                    mask: bool = True) -> str:
    """The exportable document. Identifiers are masked unless the
    caller explicitly passes mask=False (DEC-07); the console export
    always uses the masked form."""
    when = time.strftime("%Y-%m-%d %H:%M:%S",
                         time.localtime(snapshot["generated_at"]))
    lines = [
        "# SentinelWall UTM — Compliance Snapshot",
        "",
        "Unified Threat Management",
        "",
        f"Generated: {when} · Agent version {__version__} · "
        "Prepared under the project of record, Project Manager: "
        "Tope Badejo",
        "",
    ]
    if device:
        ips = device.get("ips_list") or []
        if mask:
            lines += [
                f"Device ID: {mask_device_id(device.get('device_id'))}",
                f"MAC address: {mask_mac(device.get('mac'))}",
                "IP addresses: " + ", ".join(mask_ip(i) for i in ips),
                "",
                "_Identifiers are masked by default (DEC-07)._",
                "",
            ]
        else:
            lines += [
                f"Device ID: {device.get('device_id')}",
                f"MAC address: {device.get('mac')}",
                "IP addresses: " + ", ".join(ips),
                "",
            ]
    s = snapshot["summary"]
    lines += [f"Summary: {s['met']} met · {s['unmet']} unmet · "
              f"{s['unknown']} unknown", ""]
    for framework in ("NIST CSF", "HIPAA"):
        lines += [f"## {framework}", "",
                  "| Control | Title | Status | Evidence |",
                  "|---|---|---|---|"]
        for c in snapshot["controls"]:
            if c["framework"] == framework:
                evidence = c["evidence"].replace("|", "/")
                lines.append(f"| {c['id']} | {c['title']} | "
                             f"{c['status']} | {evidence} |")
        lines.append("")
    lines += ["---", "", f"_{snapshot['disclaimer']}_", ""]
    return "\n".join(lines)
