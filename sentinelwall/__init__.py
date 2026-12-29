"""SentinelWall UTM
Unified Threat Management

Endpoint-first Unified Threat Management: a Python agent on each Mac or
Windows machine, enrolled to a console by IP + MAC + device ID, applying
per-device policies across firewall, IDS, IPS, antivirus, and content/DNS
filtering — fed by live free threat intelligence.

Honest capability labels used throughout this codebase:
- File detection is "on-arrival scanning" (folder watch + polling), NOT
  kernel real-time / pre-execution blocking. macOS Endpoint Security
  entitlement is out of scope for v1 (see build plan §2.3).
- No TLS content inspection. We inspect domains, IPs, metadata, and files.
"""

__version__ = "0.2.0"
PRODUCT_NAME = "SentinelWall UTM"
PRODUCT_FULL = "Unified Threat Management"
