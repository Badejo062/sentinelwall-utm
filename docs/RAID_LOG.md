# RAID Log: SentinelWall UTM

**Unified Threat Management**

**Project Manager:** Tope Badejo
**Version:** 1.0 — December 28, 2026 (seeded from the build plan's
architecture analysis; maintained in Smartsheet as the plan of record,
mirrored here)

## Risks

| ID | Risk | P×I | Mitigation |
|---|---|---|---|
| R-01 | A macOS update or another tool resets pf state; agent rules silently stop enforcing | M×H | Launch daemon re-applies the anchor at boot; agent self-check (`pfctl -s rules`) on heartbeat; drift raises an alert |
| R-02 | The owner declines or delays the Full Disk Access grant, blinding the TCC audit | M×H | Design degrades honestly: console shows "permission watch OFF — grant needed"; layers 1–3 still protect |
| R-03 | Free-feed licensing (OpenPhish personal-use terms; abuse.ch commercial terms) blocks future commercialization | L×M | Personal/portfolio use is compliant now; feeds are swappable modules; decision logged if productizing is raised |
| R-04 | The DNS sinkhole breaks on captive portals (hotel/café) or is bypassed by application-level DNS-over-HTTPS | H×M | One-click travel-mode pause; pf blocks for known public DoH endpoints, labeled partial |
| R-05 | Anomaly-baseline false positives in Weeks 1–2 erode trust in alerts | H×M | Warn-only posture during baseline; feedback buttons from day one; QA Lead tracks false-positive rate as a KPI |
| R-06 | Windows agent packaging: unsigned Python-built executables trip SmartScreen/AV heuristics | M×M | Wave 2 runs from source/installer script first; code-signing decision deferred and logged, never faked |
| R-07 | Cowrie internet exposure (if approved) invites real attacker interaction with the home network | L×H | Default LAN-only; internet-facing requires the owner's explicit decision plus an isolated host configuration |
| R-08 | Hosting credit burn on Wave 5 console deploys (lesson of December 27, 2026) | M×M | Batched deploys only; credit check before every deploy wave |
| R-09 | A feed changes format or terms mid-project (precedent: abuse.ch Auth-Key change, June 30, 2025) | M×L | Feed adapters isolated; weekly feed-health check on the dashboard |

## Assumptions

| ID | Assumption |
|---|---|
| A-01 | The owner's MacBook Air M2 remains the primary test bed; the owner is available for steps only he can perform (admin password, permission grants, account sign-ups) |
| A-02 | ClamAV installs cleanly via Homebrew and Talos signature databases remain reachable via `freshclam` (Cisco Talos, n.d.) |
| A-03 | Free feeds remain free for personal/portfolio use for the project's duration |
| A-04 | macOS pf and TCC behavior do not change materially mid-project (no major OS upgrade during Weeks 1–5) |

## Issues (open at kickoff)

| ID | Issue | Owner | Status |
|---|---|---|---|
| I-01 | Smartsheet sign-in timed out December 25, 2026; the plan sheet was not built | Project Manager | Open — build scheduled Week 1 with the owner present; fallback route chosen together if it blocks again |
| I-02 | Cowrie install on the owner's Mac paused mid-setup since December 21, 2026; not confirmed running | Dev Lead | Open — inherited state; Wave 3 begins by auditing what actually exists |
| I-03 | abuse.ch Auth-Key and PhishTank API key do not exist yet (owner accounts only the owner can create) | Project Manager | Open — Week 1 dependency for the feed layer. Encountered December 28, 2026: URLhaus public download endpoints return HTTP 410; exports now sit behind the free Auth-Key API |
| I-04 | Several project steps are owner-only (passwords, two-factor authentication, TCC/admin grants) and cannot be delegated | Project Manager | Standing — batched into single asks, never drip-fed |

## Dependencies

| ID | Dependency | Needed by |
|---|---|---|
| D-01 | The owner's admin and Full Disk Access grants on the MacBook | Wave 1 (M1/M2) |
| D-02 | abuse.ch Auth-Key and PhishTank API key (the owner's free accounts) | Wave 1 feed layer |
| D-03 | Smartsheet and Jira workspace access, with the owner present for sign-in | Week 1 PM track |
| D-04 | GitHub repository `Badejo062/sentinelwall-utm` created; push approvals by the owner | All waves |
| D-05 | A Windows machine or VM for Wave 2 testing (the owner's environment) | Week 3 |

## References

abuse.ch. (n.d.). *abuse.ch threat intelligence feeds: Auth-Key
requirement*. https://abuse.ch/

Cisco Talos. (n.d.). *ClamAV: Open-source antivirus engine*.
https://www.clamav.net/
