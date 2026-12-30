# SentinelWall UTM

**Unified Threat Management**

A unified threat management platform that lives on the endpoint it
protects. Every incumbent in the UTM category is a gateway appliance —
protection stays at the network edge when the laptop leaves, and the
intelligence is rented back as an annual subscription. SentinelWall UTM
inverts that: a lightweight Python agent on each Mac or Windows
machine, enrolled to a console by **IP address + MAC address + device
ID**, applying **per-device policies** across five engines — firewall,
IDS, IPS, antivirus, and content/DNS filtering — fed by live, free
threat intelligence, with a quarantine vault and plain-English alerts.

**Project Manager:** Tope Badejo
**Status:** Wave 1 engine + DEC-05 packaging built; on-Mac install
test completed with the owner (Dec 29, 2026, 70/100 — the three
remaining deductions are the owner-side activation steps). On the
owner's "build everything" direction, six further stages were built
the same day: VPN (DEC-06), activation features, Wave 3 (honeypot +
replay), Wave 4 (copilot + scam defenses + compliance), Wave 5
(hosted central console — **built, tested locally, not deployed**),
and Stage 6 distribution readiness (DEC-08). Identifiers are
masked by default in every console surface (DEC-07).
**Wave 2 — the Windows application — was built Dec 29, 2026:** a
platform layer (`sentinelwall/platform/`) puts the Windows engines
behind the same interfaces as the macOS originals — netsh
advfirewall driver, netstat/tasklist connection monitor,
ConsentStore permission watch, ClamAV + Windows Defender status,
MachineGuid enrollment identity, WireGuard tunnel services — and
`app/windows/` now holds a real Windows build (pythonw launcher,
per-user install/uninstall scripts, MSIX manifest with real
values). The shared suite is green in the build sandbox; **the
DEC-02 parity run on the owner's actual Windows machine is still
pending and is the wave's exit criterion — parity is not claimed
until the same suite passes there.**
**DEC-10 — the massive upgrade wave — was built Dec 30, 2026**
(owner direction: "keep building massively… deep research, deep
thought"): Plugin Center with server-enforced module toggles,
VPN depth (peer management, stale-handshake alerts, watchdog,
hand-off card), scheduled diagnostics + weekly report + daily
risk snapshots, backup & restore with secrets excluded, a
console design system pass, and DNS-leak + update diagnostics.
Version 0.3.0.
**Tests:** 253 Python tests passing, plus 8 Node tests for the
hosted-console functions.
**Cost to build and run Waves 1–4:** $0 (open source + free feeds).

## Project documents (the PM set)

| Document | Contents |
|---|---|
| [Project Charter](docs/PROJECT_CHARTER.md) | Purpose, objectives, stakeholders, success criteria |
| [Scope Statement](docs/SCOPE.md) | In scope, out of scope, constraints |
| [Architecture](docs/ARCHITECTURE.md) | System design, engines, honest limits |
| [Schedule](docs/SCHEDULE.md) | Five-week plan of record, Gantt, milestones M1–M5, dashboard spec |
| [RAID Log](docs/RAID_LOG.md) | Risks, assumptions, issues, dependencies |
| [Jira Ticket List](docs/JIRA_TICKETS.md) | Epics and stories SWL-101… with assignees and traceability rules |
| [Living Record](docs/LIVING_RECORD.md) | Weekly narrative, blockers, decisions, audit trail, API notes |
| [Style Guide](docs/STYLE_GUIDE.md) | APA 7th edition + Times New Roman document standard |
| [Distribution Plan](docs/DISTRIBUTION.md) | Install routes, store-readiness checklists, signing/entitlement gates (DEC-08) |

Documents follow APA style (7th edition) per the project style guide.

## What Wave 1 does (for real)

- **Enrollment** — IP + MAC + device ID, per-device token.
- **Firewall** — macOS pf anchor (`com.sentinelwall`) generated from
  policy; dry-run everywhere except the owner's Mac install, where it
  applies with his admin approval. Apple's base pf.conf is never
  edited.
- **DNS sinkhole** — local resolver (the Pi-hole model on one machine)
  over StevenBlack + URLhaus lists and per-device policy domains
  (e.g., block facebook.com on this Mac only), with a console query
  log.
- **On-arrival file scanning** — watched folders feed a four-layer
  pipeline: SHA-256 verdicts against a known-bad hash set,
  remote-access-tool installer matching, PDF structure analysis
  (pdfid method, including decompressed-stream inspection), and
  ClamAV signature scanning (graceful when not installed).
- **RAT guard** — install, installer, live-connection, and TCC
  permission watches for ScreenConnect/ConnectWise, AnyDesk,
  TeamViewer, and peers. A match needs a combination of indicators —
  never one string.
- **Quarantine vault** — caught files moved, permissions stripped,
  and recorded in a manifest (what it is, where it came from, which
  engine caught it, the evidence), with Restore and secure Delete.
  Nothing is silently deleted.
- **Console** — device card, risk score from real signals, alerts in
  plain English with evidence lines, policies, feed status, DNS log.
  No sample data: a feed shows "current" only after a real fetch.

## What the December 29 stages added

- **VPN (DEC-06)** — WireGuard tunnel in the app: import a `.conf`,
  generate a keypair, connect/disconnect, pf kill switch. Status is
  read from the real interfaces; nothing is simulated.
- **Activation pages** — Antivirus (ClamAV version, signature
  freshness, freshclam, on-demand scans), Settings for the abuse.ch
  Auth-Key (0600, never echoed; unlocks the URLhaus and
  MalwareBazaar loaders), and an Enforcement panel that reads back
  whether pf rules and DNS pointing are really in effect.
- **Honeypot + Attack Replay (Wave 3)** — a Cowrie log importer
  (real lines only; "not connected" until a log exists) and an
  incident timeline rebuilt from the store's own records.
- **Copilot + scam defenses (Wave 4)** — propose-only plain-English
  alert help, a paste-in "Check this message" analyzer, typosquat
  watch + RDAP domain-age signals (warn-first), and NIST CSF /
  HIPAA compliance snapshots scored from real device state.
- **Hosted central console (Wave 5)** — `hosted-console/` is a
  Netlify-ready multi-device console with token-authenticated
  ingest; the agent syncs only when the owner enables it (off by
  default). **Built and tested locally; not deployed.**
- **Distribution (Stage 6)** — `app/make_dmg.sh` drag-to-install
  disk image, MSIX groundwork for Windows, and
  `docs/DISTRIBUTION.md` with the honest store gates.
- **Windows application (Wave 2)** — the same engine and console
  on Windows, via the platform layer: enrollment by MachineGuid +
  MAC + IP, Windows Firewall rules generated as netsh commands
  (dry-run until an elevated apply, never silent elevation),
  netstat-based connection monitoring feeding the same detections,
  the DNS sinkhole with Windows DNS-pointing steps, ClamAV for
  Windows plus a read-only Windows Defender status, a ConsentStore
  permission watch (camera/microphone/location/screen capture —
  the honest Windows counterpart of the TCC watch, limits stated
  in the UI), and WireGuard tunnels managed as Windows services.
- **Identifier masking (DEC-07)** — Device ID, MAC, and IPs are
  masked by default everywhere they appear; full values only on an
  explicit reveal click.
- **VPN completion + Diagnostics (DEC-09)** — the VPN page now
  opens with a guided Setup checklist whose five steps (tools →
  configuration → peer → connect → verify) are read back from the
  machine, with "connected" claimed only on a fresh handshake. A
  device-to-device generator pairs two of the owner's own machines
  (Mac ↔ Windows) from the 10.66.0.0/24 tunnel range: keys are
  generated on each machine, the hand-off text carries public keys
  and a placeholder only — a private key never crosses, and a
  hand-off carrying a real foreign private key is refused.
  Auto-connect at login is an explicit setting (off by default;
  the agent attempts one connect at startup and audit-logs the real
  outcome). Full-tunnel mode is a reversible switch per
  configuration, and the kill switch now has an apply path with
  pfctl read-back verification (the Windows label stays honest:
  use WireGuard for Windows' own block-untunneled option). The new
  **Diagnostics** page runs one-button live checks of every engine
  — sinkhole round-trip, the EICAR standard test file through the
  real pipeline (quarantined, verified, securely deleted), a vault
  round-trip, feed freshness, AV presence, permission-watch
  readability, firewall read-back, and a VPN honesty check that
  fails any "connected" claim without a fresh handshake — and
  stores the last run locally. The same wave hardened the store,
  vault, feeds, enrollment, policy loader, DNS parser, and console
  POST handling against corrupt files and malformed input, each
  fix covered by tests (see docs/LIVING_RECORD.md).
- **Massive upgrade wave (DEC-10, version 0.3.0)** — a **Plugin
  Center** lists every module that exists (copilot, scam watch,
  honeypot importer, replay, compliance snapshots, hosted sync,
  scheduled diagnostics) with its real status and an on/off
  switch the server actually enforces — a disabled module's pages
  and actions refuse, they are not just hidden. The VPN gained
  **peer management** (add/remove peers, per-peer allowed IPs,
  last-handshake age and transfer counters read live from
  `wg show`), **stale-handshake alerts** and an **auto-reconnect
  watchdog** whose every attempt is audit-logged with its real
  outcome, and a one-click **hand-off card** export (public key
  only — never a private key). **Scheduled diagnostics** run the
  full check suite on an owner-set cadence and alert once on
  failure; the **Weekly Security Report** page (and Markdown
  export) is computed only from the device's own records, now
  including a daily **risk-score trend** the agent records from
  DEC-10 onward. **Backup & restore** exports the install's
  record as a zip with a manifest — feed keys, VPN private keys,
  device tokens, and quarantined files are excluded by design —
  and restores only into a fresh install. The console got one
  design system (tokens, cards, badges, real-data dashboard
  charts, designed empty states, keyboard focus basics) and a
  first-run tour card that dismisses permanently. Diagnostics
  gained a **DNS-leak check** (are queries really going through
  the sinkhole?) and an **update check** against the repo's
  version manifest that reports "cannot check" when offline
  instead of guessing "up to date."

## Honest limits (also stated in the console)

- File protection is **on-arrival scanning** (seconds), not kernel
  pre-execution blocking; the Apple Endpoint Security entitlement is
  out of scope for v1.
- **No TLS content inspection.** Domains, IPs, metadata, and files —
  not encrypted content.
- The agent protects **its own machine**; whole-network coverage
  needs a gateway position (studied in Wave 5).
- Apps with hard-coded DNS-over-HTTPS can bypass local DNS filtering;
  the mitigation is labeled partial.

## Installing SentinelWall (for everyone)

**On a Mac — three steps:**

1. Open the **SentinelWall.dmg** file you received. A window shows
   the SentinelWall app and your Applications folder.
2. Drag **SentinelWall** into **Applications**.
3. Open **SentinelWall** from Applications. The very first time,
   macOS may say it cannot verify the developer: right-click the
   app, choose **Open**, then **Open** again. (That prompt
   disappears once the app is Apple-notarized — see
   `docs/DISTRIBUTION.md`. You only do this once.)

The app opens with one short form: your name and your email. Fill
it in once and you are done — SentinelWall sets itself up, learns
what computer it is on by itself, starts automatically whenever
you log in, and quietly protects the machine in the background.
Open the app any time to see your protection status. To remove
it, delete SentinelWall from Applications like any other app.

**On Windows — built, being verified:**

The Windows application is built (Wave 2) and installs per-user,
with no administrator rights:

1. Make sure Python 3.11 or newer is installed
   (https://www.python.org/downloads/ — tick "Add python.exe to
   PATH" during setup). The installer checks and tells you in
   plain words if it is missing.
2. Run `install_windows.ps1` from the SentinelWall folder you
   received (add `-DryRun` first if you want to see exactly what
   it will do). It copies the app to your own programs folder,
   adds a Start Menu entry, and sets SentinelWall to start by
   itself each time you sign in.
3. Open **SentinelWall UTM** from the Start Menu. The first open
   shows one short form — your name and email — and the app
   enrolls the computer itself (device ID, MAC address, and IP
   address are captured automatically, shown masked, and revealed
   in full only when you click). Because the build is not yet
   code-signed, Windows SmartScreen may ask you to confirm the
   first run.

The Microsoft Store edition comes later (one click on "Get") once
the owner's Partner Center steps in `docs/DISTRIBUTION.md` are
done. The final verification step — running the shared test suite
on a real Windows machine (the DEC-02 parity gate) — is still to
happen, and this page will say so until it does.

## Install it as an app (macOS)

Per owner decision DEC-05, SentinelWall is used as a packaged
application — never as a Terminal routine:

```bash
app/build_app.sh        # assemble app/SentinelWall.app from source
app/install.sh          # install to ~/Applications + LaunchAgent
app/make_dmg.sh         # package as a drag-to-Applications disk image
```

Then open **SentinelWall UTM** from Applications like any other app:

1. **First open only:** macOS shows the standard "unidentified
   developer" prompt, because the bundle is not signed with an Apple
   Developer ID and is not notarized. Right-click the app → **Open**
   → **Open**. This one-time step is the honest cost of direct
   download distribution; no App Store or signing claims are made.
2. **Sign in once:** the app opens on a welcome screen. Enter your
   name and email; the app enrolls the computer itself — MAC address,
   device ID, and IP address are captured automatically, never typed.
3. **Done.** The dashboard shows "This computer is protected" with
   the device identity. The agent starts automatically at every
   login and keeps working in the background (per-user LaunchAgent);
   opening the app any time shows the console.

`app/uninstall.sh` removes the app and the LaunchAgent; the data
directory (device record, quarantine vault, audit log) is kept unless
`--purge-data` is passed. All three scripts accept `--dry-run`.

## Install it as an app (Windows)

```powershell
python app\windows\build_windows_app.py     # assemble the staging tree
app\windows\staging\SentinelWall\install_windows.ps1    # per-user install
app\windows\staging\SentinelWall\uninstall_windows.ps1  # remove (keeps data)
```

The installer copies the app to `%LOCALAPPDATA%\Programs\SentinelWall`,
writes a Startup-folder entry (auto-start at sign-in, per-user, no
admin), and creates a Start Menu entry. Data lives separately in
`%LOCALAPPDATA%\SentinelWall` and survives uninstall unless
`-PurgeData` is passed. Both scripts accept `-DryRun`. Details:
`app/windows/README.md`; the Store path: `app/windows/MSIX.md`.

## Run it (development)

```bash
python3 -m sentinelwall.agent enroll        # enroll this machine
python3 -m sentinelwall.agent status        # device + engine status
python3 -m sentinelwall.agent scan FILE     # scan one file now
python3 -m sentinelwall.agent update-feeds  # fetch StevenBlack/URLhaus
python3 console/app.py                      # console on 127.0.0.1:8787
python3 -m unittest discover -s tests       # 227 tests
node --test tests/hosted/hosted.test.js     # 8 hosted-function tests
```

## Roadmap

Wave 1 — macOS agent + console (Device Zero: the owner's MacBook) ·
Packaging wave (DEC-05) — macOS app bundle, first-run sign-in,
auto-start; Windows packaging groundwork · Wave 2 — Windows
application via the platform layer (built Dec 29, 2026; the DEC-02
parity run on the owner's Windows machine is the remaining exit
criterion) · Wave 3 — Cowrie honeypot + attack replay
(built Dec 29, 2026) · Wave 4 — Copilot, lookalike/NRD checks,
compliance snapshots (built Dec 29, 2026) · Wave 5 — Hosted central
console (built Dec 29, 2026; deployment is the owner's decision) ·
Stage 6 — Distribution readiness (built Dec 29, 2026; store
accounts are the owner's purchases, per docs/DISTRIBUTION.md) ·
DEC-09 — VPN completion + Diagnostics + hardening (built
Dec 29, 2026; the real-handshake field proof is the remaining
exit criterion) · DEC-10 — Massive upgrade wave: Plugin Center,
VPN depth, scheduled diagnostics + weekly report, backup &
restore, design system (built Dec 30, 2026).
