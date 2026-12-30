"""Identifier masking — owner security decision DEC-07 (Dec 29, 2026).

Device ID, MAC address, and IP addresses are vital information an
attacker can exploit, and the console may be screen-shared or
screenshotted. So every console surface masks them BY DEFAULT:

- MAC address:  first two groups + last group visible, middle hidden
                (A4:83:••:••:••:2F)
- Device ID:    first 4 + last 4 characters (35a5••••••95cf)
- IP address:   first and last octet visible, middle octets hidden
                (192.••.••.5)

Full values appear only after the owner clicks an explicit reveal
control. Masking happens server-side: the default page HTML never
contains the full identifiers (see console/app.py — the reveal path
is a separate endpoint whose response alone carries full values).
Compliance snapshots and exports mask by default too.
"""

from __future__ import annotations

BULLET = "••"


def mask_mac(mac: str | None) -> str:
    """'a4:83:e7:1b:22:2f' -> 'A4:83:••:••:••:2F'. Hyphen-separated
    input is normalised the same way. Short/odd input is fully hidden
    rather than partially leaked."""
    if not mac:
        return "—"
    groups = mac.replace("-", ":").split(":")
    if len(groups) < 4:
        return BULLET * 3
    groups = [g.upper() for g in groups]
    shown = groups[:2] + [BULLET] * (len(groups) - 3) + groups[-1:]
    return ":".join(shown)


def mask_device_id(device_id: str | None) -> str:
    """First 4 + last 4 characters; shorter IDs are fully hidden."""
    if not device_id:
        return "—"
    if len(device_id) <= 8:
        return BULLET * 4
    return f"{device_id[:4]}{BULLET * 3}{device_id[-4:]}"


def mask_ip(ip: str | None) -> str:
    """IPv4: first + last octet visible. IPv6: first + last group
    visible. Anything unrecognised is fully hidden."""
    if not ip:
        return "—"
    if "." in ip:  # IPv4
        parts = ip.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{BULLET}.{BULLET}.{parts[3]}"
        return BULLET * 3
    if ":" in ip:  # IPv6
        parts = ip.split(":")
        if len(parts) >= 3:
            return f"{parts[0]}:{BULLET}:{parts[-1]}"
        return BULLET * 3
    return BULLET * 3


def mask_ips(ips) -> list[str]:
    return [mask_ip(ip) for ip in (ips or [])]


def mask_identity(device: dict) -> dict:
    """A display copy of a device record with identifiers masked.
    The original record is not modified."""
    import json

    shown = dict(device)
    shown["device_id"] = mask_device_id(device.get("device_id"))
    shown["mac"] = mask_mac(device.get("mac"))
    try:
        ip_list = json.loads(device.get("ips") or "[]")
    except (ValueError, TypeError):
        ip_list = []
    shown["ips"] = ", ".join(mask_ips(ip_list))
    return shown
