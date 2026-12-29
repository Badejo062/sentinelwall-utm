# Architecture: SentinelWall UTM

**Unified Threat Management**

**Project Manager:** Tope Badejo
**Version:** 1.0 — December 28, 2026

## 1. System Overview

SentinelWall UTM inverts the incumbent UTM architecture. Gateway
products (e.g., Zyxel USG FLEX with Nebula, Fortinet FortiGate) inspect
traffic because all traffic passes through the appliance (Zyxel,
2025). SentinelWall instead places a lightweight Python **endpoint
agent** on each protected machine and enforces policy on that machine's
own firewall, DNS resolution, files, and connections. A **console**
presents devices, policies, alerts, quarantine, and reports. In Wave 1
the console runs locally on the protected MacBook (localhost), which
keeps hosting cost at $0 and the attack surface at zero; the
agent-to-console protocol (authenticated JSON events and policy pulls)
is designed so the same agent can later report to a hosted central
console without a rewrite (Wave 5).

```
 ENDPOINT AGENT (Python, one per machine)
   firewall driver (pf anchors)      CONSOLE (local web UI)
   local DNS sinkhole          ───►  devices · policies · alerts
   connection + log watcher    ◄───  quarantine · reports
   file/PDF scanner · RAT guard      Wave 1: localhost on the MacBook
   quarantine vault                  Wave 5: hosted central console
```

## 2. Identity and Enrollment

On install, the agent registers the machine's IP address(es), MAC
address, and device ID (macOS hardware UUID; Windows MachineGuid),
plus hostname, operating system, and agent version. The console issues
a per-device token. Policies attach to the device ID, because MAC and
device ID are stable identity whereas IP addresses change. This mirrors
the device-identification practice of incumbent platforms while moving
enforcement onto the device itself.

## 3. Engines

### 3.1 Firewall driver (pf)

The agent owns a single pf anchor, `com.sentinelwall`, loaded from its
own anchor file with `pfctl`; Apple's base `pf.conf` is never edited.
A launch daemon re-applies the anchor at boot, and the agent self-checks
for rule drift on heartbeat (risk R-01). Rule generation is a pure
function of the policy set and is unit-tested; applying rules requires
macOS, `pfctl`, and administrator rights, and otherwise runs in dry-run
mode that reports the exact commands it would execute.

### 3.2 DNS sinkhole

The agent runs a DNS resolver on 127.0.0.1 and the active network
service is pointed at it — the Pi-hole model, reduced to one machine
(Pi-hole, n.d.). Blocked domains (threat feeds and per-device policy)
receive 0.0.0.0/NODATA answers; all other queries forward upstream.
Every query is logged for the console. A documented bypass exists:
applications with hard-coded DNS-over-HTTPS can skip the local
resolver; partial mitigations are labeled partial in the console.

### 3.3 File and PDF scanning

Watched folders (Downloads, Desktop, Documents) are polled for new or
changed files, which enter a four-layer pipeline: (a) SHA-256 verdict
against a local MalwareBazaar hash set (abuse.ch, n.d.); (b) a
remote-access-tool installer match requiring a combination of
indicators; (c) PDF structure analysis following the pdfid method —
counting active-content keys (`/JS`, `/OpenAction`, `/Launch`,
`/EmbeddedFile`, and others) and decompressing FlateDecode streams
before scoring, because raw keyword counting is blind to content in
object streams (Stevens, 2020); and (d) ClamAV signature scanning,
with graceful degradation when ClamAV is absent (Cisco Talos, n.d.).
Verdicts at or above threshold produce an alert and an automatic
quarantine. Detection is labeled **on-arrival scanning**: the Apple
Endpoint Security framework, which would permit pre-execution
blocking, requires a paid entitlement and Apple's approval and is out
of scope for Version 1.

### 3.4 RAT guard

Four layers defend against remote-access abuse (MITRE ATT&CK
T1219.002; MITRE, 2024): an install watch over application inventory,
an installer watch in the scan pipeline, a live-connection watch that
flags listed processes holding outbound relay sessions, and a TCC
permission watch that diffs grants for Screen Recording, Accessibility,
and Full Disk Access. A match requires at least two independent
indicator types (name pattern, bundle ID, signer team ID, install
path); a single string never convicts, because tenant-specific instance
names vary. TCC data is read-only: the agent can observe and alert on
grants but cannot revoke them; revocation is the owner's action in
System Settings.

### 3.5 Quarantine vault

Caught files are moved into a vault directory under their SHA-256
name, permissions stripped, with a JSON manifest recording original
name and path, hash, size, download source (the macOS "Where from"
extended attribute, when present), catching engine, verdict, and
evidence. Restore returns the file and logs the override; Delete
overwrites the file with random bytes before unlinking. Nothing is
silently deleted. All vault actions enter the audit log.

## 4. Data Stores

A single SQLite database holds devices, events, alerts, the audit
trail, and the DNS log — one auditable store shared by agent and
console. Policies persist as JSON. Feed files and their fetch status
persist as files with real timestamps; a feed reports "current" only
after a fetch has actually succeeded.

## 5. Honest Limits

The platform does not inspect encrypted (TLS) content, does not claim
kernel-grade blocking, and does not protect other devices on a network
from a laptop agent. A machine already compromised with administrator
rights before installation can evade user-level observation. These
limits are stated in the console itself, not only in this document.

## References

abuse.ch. (n.d.). *URLhaus and MalwareBazaar: Malware URL and sample
sharing*. https://abuse.ch/

Cisco Talos. (n.d.). *ClamAV: Open-source antivirus engine*.
https://www.clamav.net/

MITRE. (2024). *Remote access tools: ScreenConnect (T1219.002)*.
MITRE ATT&CK. https://attack.mitre.org/techniques/T1219/002/

Pi-hole. (n.d.). *Pi-hole documentation*. https://docs.pi-hole.net/

Stevens, D. (2020). *pdfid: Triage of malicious PDF documents*.
https://blog.didierstevens.com/programs/pdf-tools/

Zyxel. (2025). *USG FLEX H series: Unified threat management
firewalls*. https://www.zyxel.com/us/en-us/products/next-gen-firewall
