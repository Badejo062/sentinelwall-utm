# Jira Ticket List: SentinelWall UTM (Project Key: SWL)

**Unified Threat Management**

**Project Manager:** Tope Badejo
**Version:** 1.0 — December 28, 2026

This file is the ticket list of record until the Jira board is built
with the owner present (Week 1; see RAID issue I-01/I-03 class
dependencies). Every ticket carries an assignee from the named roster,
a wave label, and — before it can be Done — three links: the Smartsheet
row, the GitHub commit, and the QA test evidence. That chain
(Smartsheet task → Jira ticket → GitHub commit → test evidence) is the
project's traceability discipline.

## Epics

| Epic | Title |
|---|---|
| SWL-E0 | Project Management Track |
| SWL-E1 | Wave 1 — macOS Agent & Console |
| SWL-E2 | Wave 2 — Windows Agent |
| SWL-E3 | Wave 3 — Honeypot & Replay |
| SWL-E4 | Wave 4 — Copilot & Scam Defenses |
| SWL-E5 | Wave 5 — Central Console & Closeout |

## Wave 1 Stories (SWL-E1)

| Ticket | Story | Assignee | QA | Status at kickoff |
|---|---|---|---|---|
| SWL-101 | As the owner, my MacBook enrolls with IP + MAC + device ID so the console knows this machine | Marcus Webb | Daniel Osei | Code built (workspace); on-Mac verification pending install step |
| SWL-102 | As the owner, a PDF with /Launch landing in Downloads is quarantined before I can open it | Priya Raman | Daniel Osei | Code built; unit + pipeline tests passing |
| SWL-103 | As the owner, I am alerted the moment any app gains Screen Recording permission | Priya Raman | Daniel Osei | Code built; live verification needs the owner's Full Disk Access grant (D-01) |
| SWL-104 | As the owner, I can block facebook.com on this Mac only, from one console policy | Marcus Webb | Daniel Osei | Code built; policy compiler + DNS + pf tests passing |
| SWL-105 | As the owner, every quarantined file shows what it is, where it came from, and Restore/Delete | Jenna Park | Daniel Osei | Code built; vault round-trip tests passing |
| SWL-106 | As the PM, the Smartsheet plan + RAID sheet mirrors Jira epic status weekly | Tope Badejo | — | Pending Smartsheet sign-in session with the owner (I-01) |
| SWL-107 | As the owner, my console shows real feed status — a feed is "current" only after a fetch actually succeeded | Sofia Marchetti | Daniel Osei | Code built; StevenBlack fetch verified; URLhaus blocked on Auth-Key (I-03) |
| SWL-108 | As the owner, a remote-access tool holding a live outbound connection raises a critical alert naming the tool and the connection | Priya Raman | Daniel Osei | Code built (connection monitor + combination matching) |
| SWL-109 | As the owner, the console shows one risk score per device, computed from real signals with the formula published | Jenna Park | Daniel Osei | Code built (risk score v1) |
| SWL-110 | As the PM, the GitHub repository carries the full PM document set so the project can be reviewed end to end at any time | Tope Badejo | Andre Boateng | Repo prepared in workspace; push pending the owner's approval |

## Later-Wave Stories (summary; detailed at wave kickoff)

| Ticket | Story | Epic | Assignee |
|---|---|---|---|
| SWL-201 | Windows agent reaches parity under the same test script as macOS | SWL-E2 | Marcus Webb |
| SWL-301 | Cowrie honeypot runs as a managed module and feeds attacker IPs to the console | SWL-E3 | Priya Raman |
| SWL-302 | Any incident can be replayed as a visual timeline | SWL-E3 | Jenna Park |
| SWL-401 | "Check this message" returns a scam-pattern verdict with evidence lines | SWL-E4 | Sofia Marchetti |
| SWL-402 | Lookalike and newly registered domains are flagged at the DNS layer | SWL-E4 | Sofia Marchetti |
| SWL-403 | One-click compliance snapshot (NIST CSF / HIPAA mapping) exports from real logs | SWL-E4 | Andre Boateng |
| SWL-501 | Hosted central console shows all enrolled devices in one view | SWL-E5 | Jenna Park |
