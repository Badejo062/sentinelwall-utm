# Living Record: SentinelWall UTM

**Unified Threat Management**

**Project Manager:** Tope Badejo
**Record opened:** December 28, 2026

This record is appended, never rewritten. Read top to bottom, it tells
the whole project story: what shipped, what blocked, what slipped, and
how the team moved forward.

## Decision Log

| ID | Date | Decision | Decided by | Alternatives considered |
|---|---|---|---|---|
| DEC-01 | Dec 28, 2026 | Product name: **SentinelWall UTM**, with "Unified Threat Management" written in full under the name wherever it appears, so anyone can see at a glance that it is a security product, a UTM, and a distinct platform | Tope Badejo (owner) | TopeShield; SentinelGate; GuardIQ; NorthWall |
| DEC-02 | Dec 28, 2026 | Dual-platform parity is a release gate: the same test script runs on the owner's MacBook and Windows machine, and a wave is not done until results match | Tope Badejo (owner) | macOS-only v1 with Windows as best-effort |
| DEC-03 | Dec 28, 2026 | All project documents follow APA style (7th ed.) with Times New Roman as the document font standard | Tope Badejo (owner) | Ad hoc formatting |
| DEC-04 | Dec 28, 2026 | The full project — code and PM documentation — is published to the owner's public GitHub as repository `sentinelwall-utm`; each push requires the owner's approval | Tope Badejo (owner) | Private repository (rejected: this is a portfolio build) |
| DEC-05 | Dec 29, 2026 | SentinelWall ships as a packaged application, not a Terminal-driven setup: a downloadable installer, an in-app sign-in/enrollment (the user enters their information once), automatic start at login, background operation, and the console as the app's own window. The Wave 1 engine (firewall, DNS filtering, AV/hash checks, PDF scanning, RAT guard, quarantine) is unchanged — packaging changes the body, not the heart. Roadmap effect: the packaging wave runs on macOS first, immediately after Wave 1 reaches 100/100 and always-on activation; the Windows build (Wave 2) is then built as an application from the start, with the parity gate unchanged. Honest limits recorded with the decision: Mac App Store distribution and deep endpoint-security hooks require Apple's Developer Program and entitlements (deferred, owner's call); a direct-download installer works without them, with a one-time macOS "unidentified developer" open step | Tope Badejo (owner) | Terminal/command-line operation as the user-facing form (rejected by the owner Dec 29, 2026: "I want it to be an application. Not this.") |
| DEC-06 | Dec 29, 2026 | A WireGuard-based VPN tunnel is built into the app (import .conf, in-app keypair, connect/disconnect, kill switch), closing the gap the owner named during the install test; full text in the DEC-06 note below | Tope Badejo (owner) | Leaving VPN as a plan-only item (rejected by the owner's "build everything" direction, Dec 29, 2026) |
| DEC-07 | Dec 29, 2026 | Device ID, MAC address, and IP addresses are masked by default on every console surface and in compliance exports; full values only via an explicit reveal control; full text in the DEC-07 note below | Tope Badejo (owner) | Showing full identifiers by default (rejected: identifiers are vital information; consoles get screen-shared and screenshotted) |
| DEC-08 | Dec 29, 2026 | Distribution readiness is built as far as it can go without the owner's paid accounts: .dmg packaging, MSIX groundwork, and docs/DISTRIBUTION.md recording the gates — Apple Developer Program ($99/yr) for Developer ID + notarization, Partner Center (~$19 one-time) for the Microsoft Store; Mac App Store treated as an entitlement application whose availability is NOT assured; nothing purchased, enrolled, or submitted | Tope Badejo (owner) | Waiting to think about distribution until after the stores' accounts exist (rejected: everything not requiring payment is built now) |
| DEC-10 | Dec 29, 2026 | Massive upgrade wave, owner-directed ("keep building massively… the VPN is not fully built… deep research, deep thought… build things I didn't even mention that it needs… very good design and interface… before I come back"): Plugin Center with server-enforced module toggles; VPN depth (peer management, stale-handshake alerts, auto-reconnect watchdog, transfer statistics, hand-off card export); scheduled diagnostics + weekly security report from real data with daily risk snapshots; backup & restore with secrets excluded by design; a console-wide design system pass; two new diagnostics checks (DNS leak, update check). Version 0.3.0. Benchmark research (Sophos Home/XGS, FortiClient, Zyxel Nebula/SecuReporter, Bitdefender, Malwarebytes, Cloudflare WARP, Tailscale) recorded in the plan addendum drives the build list. Field proofs unchanged: the real WireGuard handshake and the DEC-02 Windows parity run remain owner-machine sessions | Tope Badejo (owner) | Shipping the wave in smaller pieces (rejected: the owner's direction was one massive wave, built before he returns) |

## Week 1 — Mon Dec 28, 2026 – Fri Jan 1, 2027

### Shipped (December 28, 2026 — Wave 1 code, workspace build)

- Project scaffold in `~/workspace/sentinelwall-utm/`: Python agent
  package, local console, feed updater, unit tests, and the full PM
  document set (charter, scope, architecture, RAID log, schedule,
  Jira ticket list, style guide).
- Agent core: enrollment (IP + MAC + device ID); pf anchor rule
  generation with dry-run apply; DNS sinkhole loading StevenBlack +
  URLhaus-format lists and per-device policy domains; connection
  monitor (lsof parsing) with RAT-relay and port-scan detection;
  on-arrival scan pipeline (SHA-256 hash verdicts, PDF structure
  analysis, RAT installer matching, ClamAV with graceful absence);
  RAT guard with the two-indicator combination rule; TCC grant
  diffing; quarantine vault with manifest, Restore, and secure Delete.
- Console v1: Dashboard (Device Zero card, risk score v1), Alerts,
  Quarantine, Policies (natural-language rule compiler), Feeds,
  DNS log. No fabricated data anywhere: feeds report "not yet
  fetched" until a real fetch succeeds; the vault and alert lists
  start empty.
- Test evidence: 26 unit tests, all passing (PDF analyzer, hash
  checker, blocklist + sinkhole handler, quarantine round-trip,
  policy compiler, RAT guard, pf driver). End-to-end smoke test: a
  crafted malicious-pattern PDF (OpenAction + JavaScript + Launch)
  was quarantined by the pipeline with a full manifest entry.

### Blockers

| ID | Raised | Blocker | Owner | Status |
|---|---|---|---|---|
| BLK-01 | Dec 28, 2026 | URLhaus feed cannot be fetched: public download endpoints return HTTP 410; exports require the owner's free abuse.ch Auth-Key (account not yet created) | Tope Badejo | Open — StevenBlack feed verified working (86,051 entries in the build-environment fetch test); URLhaus waits on the Week 1 owner ask (I-03) |
| BLK-02 | Dec 28, 2026 | Smartsheet plan sheet not yet built (sign-in timed out Dec 25, 2026) | Tope Badejo | Open — scheduled with the owner present at his Mac (I-01) |

### Delays and how we moved forward

- None yet. The plan of record stands as versioned in SCHEDULE.md.

### API notes (running)

| API / feed | What we actually encountered |
|---|---|
| abuse.ch URLhaus | Public CSV/hostfile download endpoints return HTTP 410 (Gone) as of Dec 28, 2026; exports moved behind the free Auth-Key API (Auth-Key required since June 30, 2025). Adapter format unchanged; feed pending the owner's account |
| StevenBlack hosts | Public GitHub raw file; fetched successfully Dec 28, 2026 (86,051 domains in the build environment) |
| PhishTank | Free API key; hourly data (key not yet created — I-03). As of Dec 29, 2026: feeds.py has no PhishTank loader, so Stage 2 deliberately built no PhishTank key field |
| abuse.ch Auth-Key API | Wired Dec 29, 2026 (Stage 2): URLhaus CSV and the MalwareBazaar recent-hash export are fetched with the owner's key as the `Auth-Key` header; the key itself awaits the owner's free account (I-03) |
| RDAP | Free, rate-limited; in use since Dec 29, 2026 (Stage 4) for registration-age signals, cached locally for a week per domain |
| Emerging Threats Open | Keyless, daily rules (Wave 4) |
| netsh advfirewall (Windows) | Wave 2 (Dec 29, 2026): rule generation is pure and fixture-tested; remoteip accepts IPs/CIDRs/ranges only — hostname entries are sinkhole-enforced, never faked as rules. `show rule name=all` read-back groups fields under each "Rule Name:" line (the dashed separator follows the name, so records are parsed by name line). Rule changes require an elevated prompt; the driver never elevates itself |
| Get-MpComputerStatus (Windows Defender) | Wave 2: read via PowerShell `Get-MpComputerStatus \| ConvertTo-Json`; parsed defensively (a non-JSON or keyless answer is reported as unreadable, never guessed). Read-only — SentinelWall never changes a Defender setting |
| Windows ConsentStore (HKCU CapabilityAccessManager) | Wave 2: the TCC watch's Windows counterpart. Per-category records (webcam/microphone/location/graphicsCapture) read for the current user only; absence of a record is not proof of no access, and the graphicsCapture category's presence varies by Windows version — both limits stated in code and console copy |

### Shipped (December 29, 2026 — Packaging wave, DEC-05)

- **macOS app bundle.** `app/build_app.sh` assembles
  `SentinelWall.app` from a committed template (`app/template/`:
  Info.plist, bundle ID `com.topebadejo.sentinelwall`, version 0.2.0;
  `Contents/MacOS` launcher) plus the repo source copied into
  `Contents/Resources`. No binaries committed; ad-hoc `codesign` when
  available, explicitly not Developer ID signing or notarization.
- **Launcher.** New `sentinelwall/launcher.py`: idempotently starts
  agent + console if not running (pid-file and localhost socket
  probes) and opens the console as the app's window — the local
  console URL in the default browser, the honest stdlib route (a
  native webview needs non-stdlib PyObjC; documented, not faked).
- **Install / uninstall.** `app/install.sh` copies the bundle to
  `~/Applications` and installs a per-user LaunchAgent
  (`RunAtLoad` + `KeepAlive`) for auto-start at login and background
  operation; `app/uninstall.sh` reverses it and keeps the data
  directory unless `--purge-data`. Both support `--dry-run`, as does
  the build script.
- **First-run sign-in.** New `sentinelwall/firstrun.py` + console
  changes: with no owner profile, the console entry is a sign-in
  screen (name + email, entered once); submitting it runs the
  existing enrollment module, which auto-captures MAC address +
  device ID + IP. The dashboard then opens on a "This computer is
  protected" card with the device identity. Later launches go
  straight to the dashboard. All local; no account server exists.
- **Windows groundwork.** `app/windows/`: a layout assembler
  (`build_windows_app.py`, with `--dry-run`) staging the same source
  layout beside a `.cmd` launcher, and a plan document. Labeled
  groundwork everywhere — no Windows installer is produced; Wave 2
  builds the Windows application from the start (DEC-05).
- **Test evidence:** 41 unit tests, all passing (26 Wave 1 + 15 new:
  first-run state decisions and validation, launcher probes and
  idempotence, console sign-in → dashboard flow in a fresh data home,
  bundle template and built-bundle layout, script dry-runs writing
  nothing, install → uninstall round trip in temp directories,
  Windows staging layout). Security scan of the tree: no secrets, no
  device records, no tokens committed (see Audit Trail).
- **Not done in this wave:** the on-Mac install test itself. The
  bundle has not yet been built or opened on the owner's MacBook;
  that session (build, first-open right-click step, sign-in,
  LaunchAgent verification) is the remaining step and is performed
  with the owner present.

### Next

- Owner session at his Mac: packaged-app install test (build the
  bundle, first open, sign-in/enrollment, LaunchAgent auto-start
  check), then the Wave 1 always-on activation (pf anchor apply, DNS
  pointer, permission grants), Smartsheet + Jira board build,
  abuse.ch + PhishTank account creation, GitHub push approval.

## Audit Trail

| Date | Entry |
|---|---|
| Dec 28, 2026 | Project chartered; plan of record v1.0 baselined |
| Dec 28, 2026 | Wave 1 code built and tested in the workspace (26/26 tests passing); nothing installed on the owner's Mac |
| Dec 28, 2026 | GitHub repository prepared locally; push pending the owner's approval tap |
| Dec 29, 2026 | DEC-05 recorded: SentinelWall ships as a packaged application (owner direction) |
| Dec 29, 2026 | On-Mac install test completed with the owner (70/100); DEC-06 (VPN) and the "build everything" direction recorded |
| Dec 29, 2026 | DEC-07 recorded: identifier masking by default on all console surfaces and exports |
| Dec 29, 2026 | Stages 1–5 built in sequence, tests green per stage (63 → 80 → 90 → 109 → 115 Python; 8/8 Node for the hosted functions); hosted console built and NOT deployed |
| Dec 29, 2026 | DEC-08 recorded; Stage 6 distribution readiness built (122 Python tests passing); nothing purchased, enrolled, submitted, pushed, or deployed |
| Dec 29, 2026 | Packaging wave built and tested in the workspace (41/41 tests passing); security scan clean — no secrets, tokens, or device records in the tree; nothing installed on the owner's Mac |
| Dec 29, 2026 | Wave 2 (the Windows application) built in the workspace: platform layer + Windows engines + Windows packaging; shared suite green in the sandbox (180 Python tests; 8/8 Node unchanged); DEC-02 parity run on the owner's Windows machine still pending — parity NOT claimed; nothing pushed or deployed |
| Dec 29, 2026 | DEC-09 built in the workspace: guided VPN setup, device-to-device tunnel generator, auto-connect, full-tunnel + kill-switch apply, Diagnostics page, hardening pass (227 Python tests; 8/8 Node); field handshake proof still pending |
| Dec 30, 2026 | DEC-10 recorded and built in the workspace: Plugin Center with server-side enforcement, VPN depth, scheduled diagnostics + weekly report + risk snapshots, backup & restore with secrets excluded, console design system, two new diagnostics checks; version 0.3.0; 253 Python tests + 8/8 Node passing; nothing pushed, deployed, or installed |

**DEC-06 — VPN gap named by the owner (Dec 29, 2026).** During the on-Mac install test, the owner reviewed the packaged app and flagged that it does not yet have all the features — antivirus active and VPN named explicitly. Recorded honestly: (1) the antivirus layer exists in the scan pipeline but is inactive until ClamAV is installed on the device (the console already reports "not installed" and the risk score deducts for it); (2) a VPN tunnel was an accepted plan addition but has NOT been built in any wave to date. VPN is hereby scoped as its own roadmap item: a WireGuard-based tunnel managed from inside the app (connect/disconnect, status in the console), sequenced after the Wave 1 activation gaps close (ClamAV, abuse.ch feeds, app Full Disk Access, pf apply, DNS pointing). No VPN capability is claimed anywhere until it exists and is tested.

**DEC-07 — Identifier masking by default (Dec 29, 2026).** Owner security direction: the Device ID, MAC address, and IP addresses are vital information an attacker can exploit, and the console may be screen-shared or screenshotted. Therefore every console surface — the local console (dashboard Device Zero card and any device/enrollment view), the hosted central console, and compliance snapshots/exports — masks these identifiers BY DEFAULT. Masking formats: MAC shows the first two groups and the last group (A4:83:••:••:••:2F); Device ID shows the first 4 and last 4 characters; IP addresses show the first and last octet. Full values appear only after the owner clicks an explicit reveal control, and are masked again on page reload or navigation. Implementation rule: masked rendering is the server-rendered default — full identifiers never sit in a default page's HTML; they are carried only by the reveal response (local console: the /api/identity endpoint, served on 127.0.0.1 only). Scope note: remote endpoints appearing inside alert evidence (for example, the far end of a suspicious connection) are evidence about other machines, not this device's identifiers, and remain visible so alerts keep their value. Implemented in sentinelwall/masking.py with tests pinning that default page HTML contains the masked forms and not the full values.

**DEC-08 — Distribution direction: easy install + app stores (Dec 29, 2026).** The owner directed that SentinelWall be easy to use and install, and launch on the app stores for both Windows and Mac users. Recorded with its honest gates: (1) Mac — Developer ID signing + notarization requires the owner's Apple Developer Program enrollment ($99/yr, owner's purchase, decision pending); the guaranteed Mac route is a notarized direct-download .dmg (one-drag install, no Gatekeeper warning). A Mac App Store edition is NOT promised: full UTM capabilities (packet filtering, DNS control, endpoint security) sit behind Apple-granted entitlements and App Sandbox limits; the store edition is an entitlement application Apple may grant in reduced form or refuse. (2) Windows — Microsoft Store requires the Windows app (Wave 2) packaged as MSIX and the owner's Partner Center account (~$19 one-time); store review applies. (3) A distribution-readiness stage (dmg script, MSIX groundwork, DISTRIBUTION.md checklist, plain-words install docs) is added to the current build; no purchase, enrollment, or store submission is made without the owner's explicit go-ahead.

**DEC-08 update (Dec 29, 2026):** The owner chose "not yet" on the Apple Developer Program enrollment — build the store-ready packages first. The $99/yr enrollment stays a pending owner decision; the distribution-readiness stage proceeds without it (packages, checklists, and docs are account-independent).

### Shipped (December 29, 2026 — "Build everything" stages 1–6)

The owner completed the on-Mac install test of the packaged app (70/100, the three known deductions) and directed: "build everything right now." Six stages were built in sequence in the workspace, tests green at the end of every stage. Nothing was pushed or deployed in this run; the parent review, the GitHub push, and any deployment remain separate, approved steps.

- **Stage 1 — VPN (DEC-06 closed for the build).** `sentinelwall/vpn.py`: WireGuard .conf import (0600 storage, private key never logged/shown/audited), client keypair generation via `wg` when present, tunnel status from real `wg show` state (connected requires a handshake ≤ 180 seconds old), connect/disconnect via `wg-quick` without silent sudo (refusals return the exact admin command), and a pf kill-switch rule generator with dry-run preview through the existing PfDriver. Console gained a VPN page. Tests: 63 passing.
- **Stage 2 — Activation features.** Antivirus page (ClamAV version + real signature-file freshness, freshclam action, watched-folder scan through the existing pipeline); feed keys in-app (abuse.ch Auth-Key pasted in Settings, stored 0600 in the data directory, never logged or echoed; URLhaus + MalwareBazaar loaders now send it as the Auth-Key header and the hash set is fetchable — PhishTank has no loader in feeds.py, so no PhishTank key field was built); Enforcement panel reading back the live pf anchor and resolver configuration as a guided admin checklist. Tests: 80 passing.
- **Stage 3 — Honeypot + attack replay (Wave 3 scope).** Cowrie stays external and honest: repo bundle (`cowrie/cowrie.cfg.snippet`, README), a log importer with byte-offset state that turns real Cowrie JSON lines into alerts, "not connected" until a real log exists; Attack Replay reconstructs incidents from the store's own DNS/event/alert/audit rows in timestamp order, with step/play views. Tests: 90 passing.
- **Stage 4 — Copilot + scam defenses + compliance (Wave 4 scope).** Rule-based, propose-only copilot (per-engine meanings + suggested actions on the Alerts page; a paste-in "Check this message" analyzer with the honesty line that it sees only what was pasted); typosquat watch over an owner-kept domain list (edit distance, homoglyphs, brand-as-subdomain, cross-TLD) plus RDAP registration-age signals with caching — warn-first throughout; NIST CSF + HIPAA compliance snapshots scored from real device state, exports masked by default (DEC-07) with a not-an-audit disclaimer. Tests: 109 passing.
- **Stage 5 — Hosted central console (Wave 5 scope). BUILT, TESTED LOCALLY, NOT DEPLOYED.** `hosted-console/`: Netlify-ready static front end + functions — per-device-token ingest (tokens stored as SHA-256 hashes in the deployment environment), viewer-token read views with server-side masking on the list endpoint, Netlify Blobs storage with an honestly-labelled in-memory fallback. The agent's sync client (`sentinelwall/sync.py`) is OFF by default and makes no network call while off — a property pinned by tests. Node tests for the functions: 8/8 passing. Deployment awaits the owner's explicit go-ahead. Tests: 115 Python passing.
- **Stage 6 — Distribution readiness (DEC-08).** `app/make_dmg.sh` (drag-to-Applications disk image, dry-run supported), plain-words pass over the installer scripts' messages, a non-technical "Installing SentinelWall" section in the README, MSIX groundwork (`app/windows/AppxManifest.xml` template with marked placeholders + `app/windows/MSIX.md`), and `docs/DISTRIBUTION.md` with per-platform store-readiness checklists: accounts, costs, signing, entitlements, review risks. Auto-update recorded honestly: store editions update through their stores; a Sparkle-class updater for direct-download Mac is a flagged future integration, NOT built. Nothing was purchased, enrolled in, or submitted anywhere. Tests: 122 Python passing (plus the 8 Node tests).
- **DEC-07 (identifier masking)** was folded in during Stage 1, before the later stages were built, so every surface built afterwards (hosted console, compliance exports) inherited it. Masking lives in `sentinelwall/masking.py`; the local console renders masked values server-side and full identifiers travel only in the `/api/identity` reveal response.
- **Still owner-side, unchanged by these stages:** installing ClamAV on the Mac; creating the free abuse.ch account and pasting its key; the pf/DNS admin steps (guided in the Enforcement panel); the Apple Developer Program and Partner Center purchases (DEC-08); the hosted console deployment go-ahead (Stage 5).

### Shipped (December 29, 2026 — Wave 2: The Windows Application)

Owner direction Dec 29, 2026: keep building massively. Wave 2 builds the Windows application — an application from the start (DEC-05), not a Terminal tool — behind a new platform layer. Nothing was pushed or deployed in this run.

- **Platform layer (`sentinelwall/platform/`).** One dispatch package owns every platform split: `current()` reads `sys.platform` at call time (Linux takes the macOS-shaped path, preserving all prior sandbox behavior), and callers — agent, console, enforcement — ask the layer for engines and never name a platform tool. Every dispatch function accepts an explicit platform name for fixture tests. `config.default_data_dir()` and `enrollment._device_id()` delegate to it (Windows data: `%LOCALAPPDATA%\SentinelWall`; Windows identity: the MachineGuid, via an injectable registry reader). macOS behavior is byte-identical: the pre-existing 122 tests passed unchanged throughout.
- **Windows engines, same interfaces.** Firewall: a netsh advfirewall driver with the PfDriver contract (pure delete-then-add generation for inbound and outbound, dry-run by default, read-back of live SentinelWall rules; hostname entries are sinkhole-enforced because netsh cannot block by hostname, and the generated script says so). Connection monitor: `netstat -ano` + `tasklist` producing the identical Connection records (listeners excluded; user field honestly empty), feeding the same detections — including the ≥2-indicator rule, so a process name alone convicts on neither platform. Antivirus: ClamAV at its standard Windows paths behind the ClamAv interface, plus read-only Defender status from `Get-MpComputerStatus`. Permission watch: the ConsentStore watch (camera/microphone/location/screen capture, current-user records, read-only) behind the TCC contract, with its limits stated in code and console copy; the copilot gained the matching plain-English entry. VPN: WireGuard located on PATH or in `C:\Program Files\WireGuard`; tunnels run as Windows services via `wireguard.exe` (no wg-quick exists there), refusals returning the exact elevated-prompt command with no "sudo" wording; the kill-switch preview is labeled as not loading on Windows. The DNS sinkhole resolver is platform-neutral and reused unchanged; the enforcement panel gained the Windows read-backs (`ipconfig /all`) and admin steps (elevated prompt, Settings DNS) under the same step IDs. The console serves Windows through the same dispatch: sign-in, DEC-07 masking, Defender card, and platform-worded pages verified with the Windows layer selected.
- **Windows packaging (`app/windows/`).** The assembler now stages the full application: the shared engine plus `SentinelWall.cmd` (pythonw-first, no console window), `sentinelwall_launcher.py`, `install_windows.ps1` (per-user install to `%LOCALAPPDATA%\Programs\SentinelWall`, Startup-folder auto-start, Start Menu entry, plain-words Python check, `-DryRun`), and `uninstall_windows.ps1` (data kept unless `-PurgeData`). The MSIX manifest carries real values (entry point `SentinelWall.cmd`, version 0.2.0.0, publisher display name); the only placeholders left are the two Partner Center identity values, marked as such. Honest packaging limits stand: no MSIX is built by the assembler (needs `makeappx.exe` on a Windows machine), nothing is signed (SmartScreen prompt until signing exists), and the staged app runs on the machine's Python 3.11+ (embedding a runtime is a packaging-step decision).
- **One real bug found and fixed by the new tests:** the netsh read-back parser originally grouped rule fields by the dashed separator line, but netsh prints the separator *after* each "Rule Name:" line — fields would have detached from their rule on a real machine. Records are now grouped by name line.
- **Tests: 180 Python passing (122 prior + 58 new Windows tests), 0 skipped; 8/8 Node unchanged.** Security and attribution scans clean; standard library only.
- **Parity state, stated plainly:** the suite is green in this Linux sandbox for both platforms, with the Windows logic proven against recorded fixtures and injected fakes. **The DEC-02 parity run on the owner's actual Windows machine is still pending and is this wave's exit criterion. Parity is NOT claimed proven.** The owner-session verification steps (install, sign-in, masked identity check, shared-suite run, auto-start check, page exercises) are recorded with the wave's delivery report.
- **Three Stage-6 test assertions were updated to the new ground truth** (the staged VERSION.txt no longer says "groundwork"; the MSIX manifest no longer carries the skeleton/executable placeholders; MSIX.md no longer labels itself "groundwork only"). Each now asserts the Wave 2 reality, including that the two Partner Center placeholders remain.

**DEC-09 — Complete the VPN process; best-in-class platform push (Dec 29, 2026).** Owner direction: "complete all the VPN process and more — everything massive — the best Security UTM platform." Scoped honestly: a VPN-completion wave runs immediately after Wave 2 (Windows) lands, containing (1) a guided in-app VPN Setup flow (detects WireGuard tools, walks config import, surfaces the exact admin command, no silent sudo); (2) a device-to-device tunnel generator — the owner's own machines (Mac ↔ Windows) as WireGuard peers, a VPN he owns outright with no subscription or third party (LAN operation out of the box; internet operation documented honestly as needing a reachable endpoint); (3) auto-connect at login option; (4) full-tunnel + kill-switch apply path with read-back verification; (5) the Diagnostics page (one-button live self-checks of every engine with safe fixtures, incl. the EICAR AV test file). No VPN capability is claimed complete until a real tunnel handshake is demonstrated on the owner's machine.

### Shipped (December 30, 2026 — DEC-09: VPN Completion + Diagnostics + Hardening)

Built in the workspace under the DEC-09 record above. Nothing was pushed or deployed in this run.

- **Guided VPN Setup flow.** The VPN page opens with a five-step checklist (tools → configuration → peer → connect → verify) rendered from `VpnManager.setup_state()`, a state machine over real reads: `wg` presence (with the platform's exact install step when absent), stored configurations, the parsed peer (including the "public key still a placeholder" state), and `wg show` handshake ages. "Connected" appears only when the verify step reads back a handshake ≤ 180 seconds old.
- **Device-to-device tunnel generator.** `generate_peer_pair` pairs two of the owner's machines from the fixed range 10.66.0.0/24, allocated against all existing configurations and prior pairs, with a warning when the machine's own LAN overlaps the range. Keys are generated locally per machine: the local configuration (0600, atomic write) holds this machine's own private key; the hand-off text for the other machine contains public keys and the placeholder `__PRIVATE_KEY_GENERATED_ON_THIS_MACHINE__` only. `complete_peer_config` inserts the receiving machine's own key and REFUSES a hand-off carrying a real foreign private key. LAN operation works out of the box; the hand-off text itself documents that internet operation needs a reachable endpoint / router port forwarding. `set_peer_public_key` completes a pair whose peer key was not yet known.
- **Auto-connect at login.** A console setting (off by default) stored in `vpn.json`; the agent attempts one connect at startup and audit-logs the attempt and its real outcome. A privilege refusal leaves the tunnel down — intent is recorded, success is never fabricated.
- **Full-tunnel mode + kill-switch apply.** Per-configuration split ⇄ full switching (`0.0.0.0/0, ::/0`), reversible because the split AllowedIPs is recorded before the first switch; a configuration that arrived full-tunnel from elsewhere is refused a silent rewrite back. The kill switch now applies through the existing PfDriver with the exact `sudo pfctl` command surfaced on refusal, and `kill_switch_state()` verifies by reading the live anchor back. The off-ramp (reload the policy anchor) is shown with the result. Windows keeps the honest label: no SentinelWall-loaded kill switch there; WireGuard for Windows' own block-untunneled option is the named alternative.
- **Diagnostics page ("Verify protection").** `sentinelwall/diagnostics.py` + console page + nav entry. One button runs eight checks, each pass / fail / not-available from real results: sinkhole round-trip (blocked test domain → 0.0.0.0, control domain forwarded; only the upstream egress is stubbed, and on systems that block loopback UDP the same handler runs in-process with the transport named in the evidence); EICAR through the real pipeline (hash layer seeded with EICAR's published SHA-256; the file checks run against the real vault but a throwaway store, so no fake alert ever lands in the owner's alert list; the vault item is securely deleted and the tests prove no EICAR bytes remain on disk); vault round-trip with hash verification; feed freshness (never-fetched or > 7 days is a fail — protection is genuinely reduced); AV presence/version; TCC/ConsentStore readability; firewall read-back; and a VPN honesty check that FAILS any "connected" claim without a fresh handshake. The last run persists to `diagnostics.json` and is audit-logged. DEC-07 holds: the page shows the masked device ID and no identifiers.
- **Hardening pass (each fix has a regression test in `tests/test_hardening.py`).** (1) `Store` — a corrupt database crashed every caller at schema setup; it is now moved aside (preserved), a fresh store opens, and the recovery is audit-logged. `alerts()` gained the JSON guard `events()` already had. (2) `Vault` — a corrupt manifest raised on every vault operation; it is now moved aside and the manifest write is atomic. (3) `FeedManager` — a corrupt status file took the Feeds page down (now reads as "not yet fetched"); a download parsing to zero entries was stored, silently emptying the blocklist while claiming a fresh fetch (now refused, matching `fetch_hash_set`'s existing rule); downloads are capped at 64 MiB; status writes are atomic. (4) `enroll()` — a corrupt `device.json` crashed enrollment and every agent run (now treated as a fresh enrollment). (5) `PolicySet.load` — a corrupt `policies.json` crashed the agent at startup (now moved aside, empty set). (6) DNS parser — a label length > 63 (compression pointer or garbage) is rejected instead of misread. (7) Console `do_POST` — a malformed `Content-Length` raised out of `int()` and killed the request with no response (now 400); bodies over 2 MiB are refused (413); the body decodes with replacement instead of raising. (8) VPN inputs — endpoint and tunnel-interface strings are validated before they can reach a generated pf rule (injection-shaped values refused). Deliberately NOT gold-plated: no retry/backoff machinery, no schema migrations, no new dependencies.
- **Tests: 227 Python passing (180 prior + 47 new: 26 VPN completion, 10 diagnostics, 11 hardening), 0 skipped; 8/8 Node unchanged.** Security and attribution scans clean; standard library only.
- **Completion bar, stated plainly (per the DEC-09 record):** the VPN is complete AS SOFTWARE — setup flow, pairing, auto-connect, full-tunnel, kill switch, and diagnostics are built and test-proven. **It is not field-complete: a demonstrated real tunnel handshake on the owner's machine remains the proof, and it has not happened yet.** The owner-session steps (install WireGuard tools on both machines → generate the pair on one → carry the hand-off text → complete it on the other → fill in the peer public key if still a placeholder → Connect, running the surfaced admin command if refused → watch the Setup checklist's verify step turn done on a fresh handshake → run Diagnostics and see the VPN honesty check pass) are recorded with this wave's delivery report. The DEC-02 Windows parity run is likewise still pending and unchanged.

**DEC-10 — Massive upgrade wave (directed Dec 29, 2026; built Dec 30, 2026).** The owner directed a massive wave before he returns: finish the VPN's depth, deep research first, "things that I didn't even mention that it needs," and a very good design and interface. The research benchmarked the 2026 consoles and VPN experiences of Sophos Home/XGS, FortiClient/FortiGate, Zyxel Nebula + SecuReporter, Bitdefender, Malwarebytes, Cloudflare WARP/One Client, and Tailscale (findings in the plan addendum). Patterns adopted: Tailscale's peer list with last-seen + transfer visibility; WARP's device-posture checks and diagnostics collection (as our Diagnostics additions); SecuReporter's scheduled reporting with week-over-week comparison (as the Weekly Report); Sophos Home's plain protection-score-with-reasons (already our risk score — now with a recorded daily trend); the category-wide rule that a tunnel claims "connected" only on proof (already DEC-09's bar — extended with staleness alerts and a watchdog). Nothing was pushed, deployed, or installed in this run.

### Shipped (December 30, 2026 — DEC-10: Massive Upgrade Wave)

Built in the workspace under the DEC-10 record above. Version 0.3.0.

- **Plugin Center (`sentinelwall/plugins.py` + console page).** A registry of the seven modules that actually exist — Security Copilot, Scam Watch, Honeypot (Cowrie) Importer, Attack Replay, Compliance Snapshots, Hosted Sync, Scheduled Diagnostics & Weekly Report — each with an on/off toggle persisted in `plugins.json`. Enforcement is server-side in the console handler: a disabled module's pages AND form actions refuse with an explanation page (proven over HTTP in tests, including that the Plugin Center and core pages are never gated). Each card shows an honest state — active / off / not configured + why (Cowrie before any log exists; hosted sync off-by-default and not deployed; diagnostics schedule unset).
- **VPN depth (`sentinelwall/vpn.py`).** Peer management: `peers()` joins each configuration's peers with live `wg show` handshake ages and transfer counters (now parsed into bytes); `add_peer` / `remove_peer` edit stored configurations with the same key/endpoint validation as imports (removing a configuration's last peer is refused — delete the configuration instead). Stale-handshake alerts: with auto-connect on, a peer whose newest handshake is over 24 hours old (or absent while its interface is up) raises one deduplicated alert. Auto-reconnect watchdog: when auto-connect is on and no interface is up, the agent's maintenance tick attempts the existing connect path once and audit-logs the attempt with its real outcome — a refusal stays a refusal, logged as one. Hand-off card export: this machine's public key + tunnel address + LAN endpoint as a downloadable card; no private key is read, let alone included (test-pinned). The VPN page gained the peers table with per-peer transfer bars, add/remove forms, and the hand-off card.
- **Scheduled diagnostics + weekly report (`sentinelwall/reports.py`).** Owner-set schedule (daily/weekly) on the Weekly Report page; the agent's maintenance tick runs due schedules through the real Diagnostics suite, records the run, and raises ONE deduplicated alert naming the failing checks. Daily risk snapshots: one per local day in `risk-history.json` (same-day runs update the day's entry; history is never back-filled, and the report says so until real days accumulate). The Weekly Report page + Markdown export are computed only from store rows: alerts by severity/engine with prior-week comparison, DNS totals and top blocked domains, quarantine actions from the audit log, live VPN state, risk trend, last diagnostics record. Device ID in the export is DEC-07 masked.
- **Backup & restore (`sentinelwall/backup.py` + console page).** Export zips the data home with a manifest: owner profile, device record with the token REMOVED, a SQLite-backup copy of the database with device tokens blanked, policies/settings/state files, the vault manifest (records only), and VPN public summaries. Excluded by design and stated on the page and in the manifest: the abuse.ch feed key, every VPN configuration file and private key, the device token, and quarantined files themselves. Restore works only into a fresh install (no owner sign-in — it refuses a live one), never overwrites an existing file, and its notes say plainly what must be redone (feed key, VPN imports, fresh enrollment token). Restore is reachable from the sign-in screen, which is its whole point. Tests prove the round-trip and prove none of the secret values appear anywhere in the archive bytes.
- **Console design pass.** One design-token system in the console CSS (brand tokens, cards, badges, bar charts, designed empty states), a skip link and `<main>` landmark, `:focus-visible` outlines for keyboard use, `prefers-reduced-motion` honored, and print styles retained. The dashboard gained real-data charts (alerts by day and by engine, DNS blocks by day — all computed from the store at render, with designed empty states instead of sample data) and a first-run guided tour card that dismisses permanently (persisted in `ui-state.json`). DEC-07 masking untouched and re-verified by the existing masking tests; the smoke test now renders all 19 pages.
- **Diagnostics additions.** Two new checks join the suite (10 total): a DNS-leak check that reads the real resolver state through the Enforcement read-back (resolver not pointed at 127.0.0.1 = fail with the resolver named; unreadable = not-available, never an inference) and an update check comparing the running version against the repo's `version.json` manifest (local first, then its remote URL when configured and reachable) with three honest outcomes — up to date / update available / cannot check (offline is a state, not a pass).
- **Agent maintenance tick.** `agent.maintenance_tick` runs at most once a minute in the run loop: VPN watchdog, due scheduled diagnostics, daily risk snapshot. Each piece self-guards; a maintenance failure is reported, never fatal to protection.
- **Version 0.3.0** across the package, the macOS bundle template and built app, the MSIX manifest (0.3.0.0) and MSIX.md; the three version-pinning tests updated to the new ground truth.
- **Tests: 253 Python passing (227 prior + 26 new in `tests/test_dec10.py`), 0 skipped; 8/8 Node unchanged.** Security and attribution scans clean; standard library only.
- **Honestly not built / unchanged bars:** the real WireGuard handshake remains a field proof on the owner's machines (DEC-09 exit criterion) — DEC-10 deepens the software around it and never claims it. The DEC-02 Windows parity run is still pending. The hosted console remains built and NOT deployed. The update check's remote manifest URL is empty in the shipped `version.json` (no update server exists yet), so on an installed machine the check confirms the shipped manifest only and says exactly that.
