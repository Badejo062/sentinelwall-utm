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
**Status:** Wave 1 built (macOS agent + local console); on-Mac install
is a separate step performed with the owner present.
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

## Run it (development)

```bash
python3 -m sentinelwall.agent enroll        # enroll this machine
python3 -m sentinelwall.agent status        # device + engine status
python3 -m sentinelwall.agent scan FILE     # scan one file now
python3 -m sentinelwall.agent update-feeds  # fetch StevenBlack/URLhaus
python3 console/app.py                      # console on 127.0.0.1:8787
python3 -m unittest discover -s tests       # 26 tests
```

## Roadmap

Wave 1 — macOS agent + console (Device Zero: the owner's MacBook) ·
Wave 2 — Windows agent parity (same test script, both platforms) ·
Wave 3 — Cowrie honeypot + attack replay · Wave 4 — Copilot verdicts,
lookalike/NRD checks, anomaly baselines, compliance snapshots ·
Wave 5 — Hosted central console + portfolio packaging.
