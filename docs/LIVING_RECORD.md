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

### Next

- Owner session at his Mac: install step (LaunchDaemon, pf anchor
  apply, DNS pointer, permission grants), Smartsheet + Jira board
  build, abuse.ch + PhishTank account creation, GitHub push approval.

## Audit Trail

| Date | Entry |
|---|---|
| Dec 28, 2026 | Project chartered; plan of record v1.0 baselined |
| Dec 28, 2026 | Wave 1 code built and tested in the workspace (26/26 tests passing); nothing installed on the owner's Mac |
| Dec 28, 2026 | GitHub repository prepared locally; push pending the owner's approval tap |
