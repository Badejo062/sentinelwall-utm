# Architecture: SentinelWall UTM

**Unified Threat Management**

**Project Manager:** Tope Badejo
**Version:** 1.2 — December 29, 2026 (§6 packaging layer added in
1.1; §9 platform layer / Wave 2 Windows application added)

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

### 3.1 Firewall driver (pf on macOS; netsh on Windows)

The agent owns a single pf anchor, `com.sentinelwall`, loaded from its
own anchor file with `pfctl`; Apple's base `pf.conf` is never edited.
A launch daemon re-applies the anchor at boot, and the agent self-checks
for rule drift on heartbeat (risk R-01). Rule generation is a pure
function of the policy set and is unit-tested; applying rules requires
macOS, `pfctl`, and administrator rights, and otherwise runs in dry-run
mode that reports the exact commands it would execute. The Windows
counterpart (§9) generates `netsh advfirewall` commands under the same
contract — pure generation, dry-run by default, elevated apply only —
with one honest difference: netsh cannot block by hostname, so hostname
entries are enforced by the DNS sinkhole on Windows and the generated
script says so.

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
System Settings. On Windows the same watch reads the ConsentStore
registry records (camera, microphone, location, screen capture) with
the same read-only diffing contract and the same honesty about its
limits (§9).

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

## 5. Identifier Masking (DEC-07)

Owner decision DEC-07 (December 29, 2026): device identifiers —
Device ID, MAC address, and IP addresses — are masked by default on
every console surface, because they are vital information an attacker
can exploit and the console may be screen-shared or screenshotted.
`sentinelwall/masking.py` is the single implementation: MAC addresses
show the first two groups and the last group (A4:83:••:••:••:2F);
Device IDs show the first 4 and last 4 characters; IP addresses show
the first and last octet.

Masking is applied at render time, server-side: the default page HTML
contains only masked values. Full values travel only in the reveal
response — in the local console, the `/api/identity` JSON endpoint
(127.0.0.1 only), fetched when the owner clicks "Show full details";
a page reload or navigation returns to masked. The hosted central
console (Wave 5) applies the same rule in its device views, and
compliance snapshots/exports (Wave 4) mask by default. Remote
endpoints inside alert evidence are not this device's identifiers
and stay visible as evidence.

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

**Windows application.** `app/windows/` holds the Wave 2 Windows
build: an assembler that stages the shared engine beside the Windows
entry points (`SentinelWall.cmd`, a pythonw no-console launcher,
per-user install/uninstall PowerShell scripts, and the MSIX
manifest). Install is per-user with a Startup-folder auto-start
entry — the LaunchAgent counterpart. See §9 for the platform layer
the Windows engines live behind.

**Packaging limits.** Direct-download distribution without an Apple
Developer ID means the first open requires the standard right-click →
Open step for an "unidentified developer." The packaging layer makes
no Endpoint Security entitlement claims; §3.3's on-arrival scanning
label is unchanged by packaging.

## 7. Feature Waves Built on the Engine (December 29, 2026)

The owner's "build everything" direction of December 29, 2026 was
executed as six stages on top of the Wave 1 engine and the DEC-05
packaging layer. Each stage is a module (or folder) of its own, with
the same honesty rules: real state or an explicit "not installed /
not configured / not connected" label.

**VPN (DEC-06; `sentinelwall/vpn.py`).** A WireGuard tunnel managed
from the console: import a `.conf` (stored 0600 locally, private key
never logged or displayed), generate a client keypair when `wg`
exists, connect/disconnect through `wg-quick` — invoked without
sudo by design, with refusals surfaced as the exact admin command
to run. Tunnel state is read from `wg show`; "connected" requires a
live interface and a handshake no older than 180 seconds. The kill
switch is pf anchor rule generation (endpoint + tunnel interface
only) applied through the existing PfDriver, dry-run first.

**Activation (`sentinelwall/av.py`, `feedkeys.py`, `feeds.py`,
`enforcement.py`).** The console gained an Antivirus page (ClamAV
version parsed from `clamscan --version`, signature freshness from
the real database files, freshclam on demand, watched-folder scans
through the existing pipeline); a Settings page where the owner
pastes the abuse.ch Auth-Key (stored 0600 in the data directory,
never logged or echoed; the URLhaus and MalwareBazaar loaders send
it as the `Auth-Key` header); and an Enforcement panel that reads
back the live pf anchor and the system resolver configuration and
presents the remaining admin steps as a guided checklist.

**Honeypot and replay (`sentinelwall/cowrie.py`, `replay.py`).**
Cowrie stays a separate open-source program; the integration is a
log importer with a byte-offset state file that turns real Cowrie
JSON lines (logins, commands, sessions) into alerts, and reports
"not connected" until a real log exists at the configured path.
The repo carries the configuration bundle under `cowrie/`. Attack
Replay rebuilds an incident from the store's own rows — DNS log,
events, alerts, audit — in timestamp order around an anchor alert.

**Copilot, scam defenses, compliance (`copilot.py`,
`scamwatch.py`, `compliance.py`).** The copilot is rule-based and
propose-only: per-engine plain-English meanings and suggested
actions, plus a paste-in message analyzer (header/link/urgency
heuristics) that analyzes only what the owner pastes and says so.
Scam watch compares seen domains against an owner-kept list
(edit distance, homoglyph normalisation, brand-as-subdomain,
cross-TLD) and checks registration age over RDAP with a local
cache — warn-first, never a block. Compliance snapshots score
NIST CSF and HIPAA controls from a state dict assembled out of
real signals; unmet shows as unmet, and exports mask identifiers
(§5) and carry a not-an-audit disclaimer.

**Hosted central console (`hosted-console/`, `sentinelwall/sync.py`).**
A Netlify-ready app: an ingest function authenticated per device
token (SHA-256 hashes in the deployment environment), viewer-token
gated list/detail functions whose list responses are masked
server-side (§5), and a static front end that renders masked until
reveal. Storage prefers Netlify Blobs and falls back to function
memory with the downgrade stated in every response. The local
agent's sync client is off by default; while off it makes no
network call, a property the tests pin. **The hosted console is
built and locally tested only — it is not deployed.**

**Distribution (Stage 6).** `app/make_dmg.sh` packages the app as
a drag-to-Applications disk image; `app/windows/` adds an MSIX
manifest template and packaging steps. Accounts, signing,
entitlements, and store-review realities — including that Mac App
Store availability is not assured — are recorded in
`docs/DISTRIBUTION.md`.

## 8. Honest Limits

The platform does not inspect encrypted (TLS) content, does not claim
kernel-grade blocking, and does not protect other devices on a network
from a laptop agent. A machine already compromised with administrator
rights before installation can evade user-level observation. These
limits are stated in the console itself, not only in this document.

## 9. Platform Layer — Wave 2: The Windows Application

Wave 2 (December 29, 2026) adds Windows as an application from the
start (DEC-05), under the dual-platform parity gate (DEC-02). All
platform-specific capability now sits behind one dispatch layer,
`sentinelwall/platform/`: callers (agent, console, enforcement) ask
the layer for an engine and never name a platform tool themselves.
Selection reads `sys.platform` at call time, and every dispatch
function accepts an explicit platform name so the Windows
implementations are testable on any host with recorded fixtures.

Behind the shared interfaces, the Windows implementations are:

- **Identity** — the MachineGuid registry value
  (`HKLM\SOFTWARE\Microsoft\Cryptography`), read through an
  injectable reader, feeding the same enrollment contract and the
  same DEC-07 masking as the macOS hardware UUID.
- **Firewall** — a netsh advfirewall driver with the PfDriver
  contract: pure command generation (delete-then-add, inbound and
  outbound), dry-run by default, apply only on Windows with netsh
  present, read-back of the live SentinelWall rules. Rule changes
  need an elevated prompt; the driver never elevates itself.
  Hostname entries cannot be expressed in netsh and are enforced
  by the DNS sinkhole instead — the generated script says so in
  comments rather than pretending a rule exists.
- **Connection monitor** — `netstat -ano` rows joined with
  `tasklist /fo csv` process names, producing the identical
  Connection record shape as the lsof parser (listeners excluded;
  the user field is honestly empty, because netstat has no owner
  column), feeding the same RAT-relay and port-scan detections.
- **DNS sinkhole** — the resolver is platform-neutral wire-format
  code and is reused unchanged; the platform layer adds the
  Windows resolver read-back (`ipconfig /all`) and the Windows
  DNS-pointing steps in the enforcement checklist.
- **Antivirus** — ClamAV detected at its standard Windows install
  paths behind the ClamAv interface, plus a read-only Windows
  Defender status parsed from `Get-MpComputerStatus` JSON.
  SentinelWall reads Defender's state; it never changes a Defender
  setting. Absence of either engine is reported, never papered
  over.
- **Permission watch** — the ConsentStore watch: read-only diffing
  of the current user's CapabilityAccessManager ConsentStore
  records for camera, microphone, location, and screen capture,
  behind the TCC watch's contract (same status/diff shape, its own
  labels and Settings guidance). Its limits are stated in code and
  console copy: current-user records only, read-only, and the
  absence of a record is not proof an app never accessed a device.
- **VPN** — WireGuard located on PATH or in its standard install
  directory. Windows has no `wg-quick`: tunnels are installed and
  removed as Windows services via `wireguard.exe
  /installtunnelservice` and `/uninstalltunnelservice`, with the
  same refusal honesty as macOS (the exact command is returned for
  an elevated prompt; the word "sudo" never appears). The
  kill-switch preview remains a macOS pf generation and is labeled
  as not loading on Windows.
- **Paths** — data in `%LOCALAPPDATA%\SentinelWall`; the installed
  application in `%LOCALAPPDATA%\Programs\SentinelWall` (per-user,
  no administrator rights), with a Startup-folder entry as the
  auto-start mechanism.

The shared test suite covers both platforms — the Windows logic
through fixtures and injected fakes — and is green in the build
sandbox (180 Python tests). Parity under DEC-02 is a stronger
claim: the same suite must pass on the owner's actual Windows
machine. That run is still pending and is Wave 2's exit criterion;
this document does not claim it.

## 10. VPN Completion and Diagnostics (DEC-09)

The DEC-09 wave completed the VPN as software and added the
diagnostics layer, without changing the DEC-06 honesty contract:
state is read back from the machine, and no claim outruns its
evidence.

- **Guided setup as a state machine** (`VpnManager.setup_state`).
  Five steps — tools, configuration, peer, connect, verify — each
  computed from live reads (`wg` presence, stored configurations,
  the parsed peer, `wg show` handshake ages). The verify step is
  "done" only when a handshake no older than
  `HANDSHAKE_FRESH_SECONDS` (180 s) is read back. Platform install
  guidance is data (`INSTALL_STEPS`), not prose scattered through
  templates.
- **Device-to-device pairing.** `generate_peer_pair` allocates two
  addresses from the fixed tunnel range 10.66.0.0/24 against every
  existing configuration and prior pair (conflict-checked,
  including a warning when the machine's own LAN overlaps the
  range). The security invariant is structural: the local
  configuration — the only artifact containing a private key — is
  written by the same `_store_config_text` path as imports
  (0600, atomic), while the hand-off artifact is generated from a
  separate template that contains the peer's public key, this
  machine's public key, and the literal placeholder
  `__PRIVATE_KEY_GENERATED_ON_THIS_MACHINE__`.
  `complete_peer_config` enforces the invariant on receipt: a text
  whose PrivateKey line holds a real non-placeholder key is
  refused, so the application cannot be made to store another
  machine's private key through this flow. Endpoint strings are
  validated (`validate_endpoint`) before they can reach a pf rule.
- **Auto-connect.** A setting in `vpn.json` (off by default). The
  agent's run mode calls `autoconnect_attempt()` once at startup;
  the attempt and its outcome are audit rows. A privilege refusal
  leaves the tunnel down — the setting records intent, never a
  fabricated success.
- **Full-tunnel mode.** `set_tunnel_mode` rewrites the peer's
  AllowedIPs between the recorded split value and
  `0.0.0.0/0, ::/0`. The split value is recorded before the first
  switch; a configuration that arrived full-tunnel from elsewhere
  is never silently rewritten back, because its split value is
  unknowable. The kill switch gained an apply path over the
  existing `PfDriver` plus a read-back state (`kill_switch_state`)
  derived from `pfctl -s rules`, and an off-ramp command that
  reloads the policy anchor. On Windows the response carries the
  honest label: no SentinelWall-loaded kill switch exists there.
- **Diagnostics** (`sentinelwall/diagnostics.py`). Eight checks
  behind one runner, each returning pass / fail / not-available
  with evidence lines. Two design points matter. First, the file
  checks (EICAR, vault round-trip) run against the REAL vault but
  a THROWAWAY store, so a self-test can never plant a fake alert
  in the owner's alert list; the run itself is the audit record
  (`diagnostics.json` plus a `diagnostics_run` audit row). Second,
  every check is wrapped: an exception becomes a fail result with
  the error named, because a diagnostics page that crashes on a
  broken engine would hide exactly what it exists to show. The DNS
  check stubs only the upstream egress (a canned A record); the
  parse → verdict → response path is the production code, over a
  live loopback socket where the OS permits one.
- **Hardening.** The same wave closed the robustness gaps the new
  code paths exposed: store corruption recovery (damaged database
  moved aside, recovery audit-logged), JSON guards mirroring the
  one `events()` already had, atomic writes for the vault manifest
  and feed status, a zero-entry refusal and a 64 MiB cap on feed
  downloads, guarded loads for the device record and policy file,
  a DNS label-length bound, and console POST input validation
  (malformed `Content-Length` → 400, oversized → 413). Each fix
  has a regression test in `tests/test_hardening.py`.

The suite stands at 227 Python tests plus the 8 Node tests. The
DEC-02 parity statement above is unchanged by this wave.

## 11. DEC-10: Plugin Center, VPN Depth, Reporting, Backup, Design

Four new modules and one console-wide pass, all standard-library,
all behind the same honesty rules.

**Plugin Center (`sentinelwall/plugins.py`).** A static registry
(MODULES) names the seven feature modules that exist — copilot,
scamwatch, cowrie, replay, compliance, hosted-sync,
diagnostics-sched — with the URL prefixes and POST actions each
owns. `PluginSettings` persists per-module enabled flags in
`plugins.json` (default on; corrupt file → defaults; unknown id →
KeyError). Enforcement lives in the console handler, not the
templates: `module_for_path()` is consulted on every GET and
POST, and a disabled module's routes return an explanation page.
The Plugin Center's own routes and the core pages belong to no
module and can never be gated. `module_status()` composes each
card's honest state from the module's own status source (Cowrie
config, sync settings, diagnostics schedule) — states are read,
never stored claims.

**VPN depth.** `VpnManager.peers()` joins parsed configuration
peers with the live `wg show` peer table by public key;
`parse_transfer_bytes()` converts wg's human counters to bytes
at parse time so the console chart and peer table share one
source. Peer add/remove rewrite the stored configuration through
the same validators as import (key shape, endpoint injection
guard) with atomic 0600 writes. The watchdog and stale-peer
alerts are pure functions of two honest inputs — the
auto-connect setting (owner intent) and `wg show` (liveness) —
and every watchdog attempt lands in the audit log with its real
outcome. The hand-off card is built from the keypair's PUBLIC
key plus local addressing only; the private key file is never
opened by that code path.

**Reporting (`sentinelwall/reports.py`).** Risk snapshots are
append-only JSON (`risk-history.json`), one entry per local day,
updated in place within the day — the trend's integrity rule is
that history is only ever written at the time it describes. The
weekly report is a pure function of store rows plus a live VPN
status read; the same dict renders the console page and the
Markdown export, so the two can never disagree. Scheduled
diagnostics reuse the Diagnostics engine unchanged; the
schedule (`diagnostics-schedule.json`) is cadence state only,
and failure alerting deduplicates on the open-alert title.

**Backup (`sentinelwall/backup.py`).** The archive is built from
an explicit allow-list, not a directory walk: that is what makes
the secret exclusions structural rather than filtered. The
database travels as a SQLite backup-API copy whose device
tokens are blanked in the copy (the live database is never
modified); the device record travels with its token key
removed. Restore is fresh-install-only and write-if-absent, so
its conflict rule is total: nothing existing is ever replaced.

**Design system.** The console CSS is one token set (`:root`
custom properties) with shared card/badge/bar/empty-state
components; charts are server-rendered bars over store counts —
no client-side data, no JavaScript charting, nothing to drift
from the rows the Alerts/DNS pages show. Tour dismissal is the
only new persisted UI state (`ui-state.json`).

**Diagnostics additions.** The DNS-leak check delegates to the
Enforcement panel's resolver read-back — one source of truth for
"where do queries go" — and the update check reads a manifest
(`version.json`, local then remote) through an injectable
fetcher, with "cannot check" as a first-class outcome.

The suite stands at 253 Python tests plus the 8 Node tests.
Version 0.3.0.

## References

abuse.ch. (n.d.). *URLhaus and MalwareBazaar: Malware URL and sample
sharing*. https://abuse.ch/

Apple. (n.d.). *Daemons and services: Creating Launch Daemons and
Agents*. Apple Developer Documentation.
https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html

Cisco Talos. (n.d.). *ClamAV: Open-source antivirus engine*.
https://www.clamav.net/

Cowrie Project. (n.d.). *Cowrie SSH/Telnet honeypot*.
https://github.com/cowrie/cowrie

Donenfeld, J. A. (n.d.). *WireGuard: Fast, modern, secure VPN
tunnel*. https://www.wireguard.com/

European Institute for Computer Antivirus Research. (n.d.). *The
EICAR standard anti-virus test file*.
https://www.eicar.org/download-anti-malware-testfile/

MITRE. (2024). *Remote access tools: ScreenConnect (T1219.002)*.
MITRE ATT&CK. https://attack.mitre.org/techniques/T1219/002/

National Institute of Standards and Technology. (2024). *The NIST
Cybersecurity Framework (CSF) 2.0* (CSWP 29).
https://doi.org/10.6028/NIST.CSWP.29

Pi-hole. (n.d.). *Pi-hole documentation*. https://docs.pi-hole.net/

Stevens, D. (2020). *pdfid: Triage of malicious PDF documents*.

U.S. Department of Health and Human Services. (n.d.). *Summary of
the HIPAA security rule*. https://www.hhs.gov/hipaa/for-professionals/security/
https://blog.didierstevens.com/programs/pdf-tools/

Zyxel. (2025). *USG FLEX H series: Unified threat management
firewalls*. https://www.zyxel.com/us/en-us/products/next-gen-firewall
