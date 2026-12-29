# Architecture: SentinelWall UTM

**Unified Threat Management**

**Project Manager:** Tope Badejo
**Version:** 1.1 — December 29, 2026 (§6 packaging layer added)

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

## 6. Packaging Layer (DEC-05)

Owner decision DEC-05 (December 29, 2026) added a packaging layer
around the unchanged Wave 1 engine: SentinelWall is distributed and
used as an application, not as a set of Terminal commands. The layer
has four parts.

**Bundle.** `app/build_app.sh` assembles `SentinelWall.app` from a
committed template (`app/template/`: `Info.plist` with bundle
identifier `com.topebadejo.sentinelwall`, and the `Contents/MacOS`
launcher) plus the repository source — `sentinelwall/` and `console/`
copied into `Contents/Resources`. No binaries are built or committed;
the bundle is a folder of text assembled on demand. If `codesign` is
present the bundle receives an ad-hoc signature, which is explicitly
not Apple Developer ID signing and not notarization.

**Launcher.** The bundle executable runs `sentinelwall.launcher`,
which idempotently starts the agent and the console if they are not
already running (pid-file probe for the agent, localhost socket probe
for the console) and opens the console as the app's window. The
window is the local console URL in the default browser: a native
embedded webview requires PyObjC/WebKit bindings that are not part of
the Python standard library, and the stdlib-only constraint is a
project rule, so the browser route is the documented, honest choice.

**Auto-start.** `app/install.sh` copies the bundle to
`~/Applications` and installs a per-user LaunchAgent
(`com.topebadejo.sentinelwall`, `RunAtLoad` + `KeepAlive`) that runs
the agent at login — the "starts automatically, keeps working in the
background" behavior, with no root and no system daemon.
`app/uninstall.sh` reverses the install and keeps the data directory
unless `--purge-data` is given. All scripts support `--dry-run`.

**First run.** The console entry is state-driven
(`sentinelwall.firstrun`): with no owner profile on disk, every page
leads to a sign-in screen where the owner enters a name and email
once; submitting it calls the existing enrollment module, which
auto-captures MAC address, device ID, and IP addresses, and the
dashboard then opens on a "This computer is protected" card showing
that identity. With a profile present, the app opens straight to the
dashboard. The profile is a local JSON file; Wave 1 has no account
server.

**Windows groundwork.** `app/windows/` holds a layout assembler that
stages the identical source layout beside a `.cmd` launcher, and a
plan document. It is groundwork for Wave 2 — which builds the
Windows agent as an application from the start — and is labeled as
such everywhere it appears; it produces no installer.

**Packaging limits.** Direct-download distribution without an Apple
Developer ID means the first open requires the standard right-click →
Open step for an "unidentified developer." The packaging layer makes
no Endpoint Security entitlement claims; §3.3's on-arrival scanning
label is unchanged by packaging.

## 7. Honest Limits

The platform does not inspect encrypted (TLS) content, does not claim
kernel-grade blocking, and does not protect other devices on a network
from a laptop agent. A machine already compromised with administrator
rights before installation can evade user-level observation. These
limits are stated in the console itself, not only in this document.

## References

abuse.ch. (n.d.). *URLhaus and MalwareBazaar: Malware URL and sample
sharing*. https://abuse.ch/

Apple. (n.d.). *Daemons and services: Creating Launch Daemons and
Agents*. Apple Developer Documentation.
https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html

Cisco Talos. (n.d.). *ClamAV: Open-source antivirus engine*.
https://www.clamav.net/

MITRE. (2024). *Remote access tools: ScreenConnect (T1219.002)*.
MITRE ATT&CK. https://attack.mitre.org/techniques/T1219/002/

Pi-hole. (n.d.). *Pi-hole documentation*. https://docs.pi-hole.net/

Stevens, D. (2020). *pdfid: Triage of malicious PDF documents*.
https://blog.didierstevens.com/programs/pdf-tools/

Zyxel. (2025). *USG FLEX H series: Unified threat management
firewalls*. https://www.zyxel.com/us/en-us/products/next-gen-firewall
