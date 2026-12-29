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
| PhishTank | Free API key; hourly data (key not yet created — I-03) |
| RDAP | Free, rate-limited; per-domain verification only (Wave 4) |
| Emerging Threats Open | Keyless, daily rules (Wave 4) |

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
| Dec 29, 2026 | Packaging wave built and tested in the workspace (41/41 tests passing); security scan clean — no secrets, tokens, or device records in the tree; nothing installed on the owner's Mac |
