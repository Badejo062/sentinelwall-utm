# Schedule: SentinelWall UTM — Five-Week Plan of Record

**Unified Threat Management**

**Project Manager:** Tope Badejo
**Version:** 1.0 — December 28, 2026

The build moves faster than the record: the plan of record spans five
weeks, like a real engagement. If a wave finishes early, the record
shows the actual finish; if it slips, the original date remains visible
and the delay is logged with its cause and recovery (see
LIVING_RECORD.md). The schedule is versioned, never silently
re-baselined.

| Week | Dates | Phase / Wave | Focus | Milestone (exit criteria) |
|---|---|---|---|---|
| 1 | Mon Dec 28, 2026 – Fri Jan 1, 2027 | Wave 1 core | Kickoff and charter; Smartsheet plan and Jira board built (with the owner present); macOS agent skeleton, enrollment (IP + MAC + device ID), pf anchor driver, DNS sinkhole live on the MacBook | **M1 — First device enrolled and enforcing:** MacBook enrolled; firewall rules and DNS filtering demonstrably working; console v0.1 |
| 2 | Mon Jan 4 – Fri Jan 8, 2027 | Wave 1 completion | Antivirus layers (hash set + ClamAV), Downloads watcher, PDF pipeline, RAT guard (four layers), TCC audit, quarantine vault; QA pass and false-positive tuning | **M2 — Owner Requirement #1 verified:** malicious-pattern PDF caught and quarantined on the MacBook; RAT install/connection/permission alerts demonstrated live |
| 3 | Mon Jan 11 – Fri Jan 15, 2027 | Wave 2 + Wave 3 start | Windows agent parity (firewall cmdlets, Event Log 4625, Defender status); Cowrie install finished from its paused state; console integration begins | **M3 — Two platforms, one console:** Windows device enrolled with per-device policy; Cowrie recording sessions into the console |
| 4 | Mon Jan 18 – Fri Jan 22, 2027 | Wave 3 completion + Wave 4 | Attack replay timeline; copilot verdicts; "Check this" flow; lookalike (dnstwist) and newly-registered-domain (RDAP) checks; anomaly baselines; natural-language policy compiler; compliance snapshot export | **M4 — Scam-defense demo:** screen-share scam pattern verdicted end to end (lure → RAT → permission) with evidence lines; NIST/HIPAA snapshot exported |
| 5 | Mon Jan 25 – Fri Jan 29, 2027 | Wave 5 + closeout | Hosted central console; multi-device view; portfolio page and demo script; project closeout report; lessons learned | **M5 — Shipped and storied:** central console live; portfolio updated; closeout and full audit trail complete |

## Schedule Addendum (December 29, 2026 — DEC-05)

Owner decision DEC-05 inserted a packaging wave ahead of Wave 2,
without re-baselining the plan of record above: SentinelWall ships
as a packaged application, so the macOS packaging work (app bundle,
first-run sign-in, auto-start LaunchAgent, Windows packaging
groundwork) runs inside Week 1, immediately after Wave 1 reaches
100/100 and always-on activation on the owner's MacBook. Wave 2 then
builds the Windows agent as an application from the start; the
parity gate (DEC-02) and milestones M1–M5 are unchanged. Actual
finish: packaging code built and tested December 29, 2026 (41/41
tests); the on-Mac install test with the owner present remains the
wave's exit step.

## Schedule Addendum (December 29, 2026 — "Build Everything", DEC-06/07/08)

On December 29, 2026, after the on-Mac install test (70/100), the
owner directed that all remaining scope be built immediately. It
was executed the same day as six sequenced stages, ahead of the
plan-of-record weeks above, which are NOT re-baselined: Stage 1 —
VPN (DEC-06); Stage 2 — activation features (antivirus page,
in-app feed keys, enforcement panel); Stage 3 — Wave 3 scope
(Cowrie import + attack replay); Stage 4 — Wave 4 scope (copilot,
scam defenses, compliance snapshots); Stage 5 — Wave 5 scope
(hosted central console, built and locally tested, **not
deployed** — M5's "central console live" still awaits the owner's
deployment go-ahead); Stage 6 — distribution readiness (DEC-08).
DEC-07 (identifier masking) was folded in from Stage 1 onward.
Test evidence: 122 Python tests passing plus 8/8 Node tests for
the hosted functions, green at the end of every stage. Still
owner-gated and unchanged: Wave 2 (Windows application, DEC-02
parity), the Mac activation steps (ClamAV install, abuse.ch
account, pf/DNS admin steps), the store accounts in
docs/DISTRIBUTION.md, and the Stage 5 deployment decision.

## Schedule Addendum (December 29, 2026 — Wave 2: The Windows Application)

Later on December 29, 2026, under the owner's "keep building
massively" direction, Wave 2 was built in the workspace: the
platform layer, the Windows engines behind the shared interfaces,
the console's Windows dispatch, and the real Windows packaging in
`app/windows/`. The plan of record above is NOT re-baselined.
Test evidence: 180 Python tests passing in the build sandbox
(122 prior + 58 new) plus the 8/8 Node tests, unchanged. **Wave
2's exit criterion is unchanged and still open: the DEC-02 parity
run — the same suite passing on the owner's actual Windows
machine, with the install/sign-in/auto-start verification steps —
happens in an owner session and has not happened yet.** Also
still owner-gated and unchanged: the Mac activation steps, the
store accounts in docs/DISTRIBUTION.md (Partner Center identity
values are the only remaining MSIX placeholders), and the Stage 5
deployment decision.

## Schedule Addendum (December 30, 2026 — DEC-09: VPN Completion + Diagnostics + Hardening)

Under the owner's December 29, 2026 direction ("complete all the
VPN process and more — everything massive — the best Security UTM
platform"), the DEC-09 wave was built in the workspace: the guided
VPN Setup flow, the device-to-device tunnel generator, the
auto-connect option, the full-tunnel switch and kill-switch apply
path with read-back verification, the Diagnostics page, and an
evidence-based hardening pass across the store, vault, feeds,
enrollment, policy loader, DNS parser, and console. The plan of
record above is NOT re-baselined. Test evidence: 227 Python tests
passing in the build sandbox (180 prior + 47 new) plus the 8/8
Node tests, unchanged. **The DEC-09 completion bar is stated
plainly: the VPN is complete as software; the field proof — a
demonstrated real tunnel handshake on the owner's machine, run as
an owner session — is still outstanding and is this wave's exit
criterion.** Also still owner-gated and unchanged: the DEC-02
Windows parity run, the Mac activation steps (ClamAV install, the
abuse.ch Auth-Key, Full Disk Access for the app, the pf/DNS admin
steps), the store accounts in docs/DISTRIBUTION.md, and the
Stage 5 deployment decision. docs/DISTRIBUTION.md is unaffected
by this wave: nothing about packaging, signing, or store
readiness changed.

## Schedule Addendum (December 30, 2026 — DEC-10: Massive Upgrade Wave)

Under the owner's December 29, 2026 direction ("keep building
massively… the VPN is not fully built… deep research, deep
thought… build things I didn't even mention that it needs… very
good design and interface… before I come back"), the DEC-10 wave
was built in the workspace after a benchmark pass over the 2026
consoles and VPN experiences of Sophos Home/XGS, FortiClient/
FortiGate, Zyxel Nebula + SecuReporter, Bitdefender,
Malwarebytes, Cloudflare WARP/One Client, and Tailscale
(findings in the build-plan addendum). Shipped: the Plugin
Center with server-enforced module toggles; VPN depth (peer
management, stale-handshake alerts, the auto-reconnect watchdog,
transfer statistics, hand-off card export); scheduled
diagnostics and the weekly security report with daily risk
snapshots; backup & restore with secrets excluded by design; a
console-wide design system pass with real-data dashboard charts
and a dismissible first-run tour; and two new diagnostics checks
(DNS leak, update check). Version 0.3.0. The plan of record
above is NOT re-baselined. Test evidence: 253 Python tests
passing in the build sandbox (227 prior + 26 new) plus the 8/8
Node tests, unchanged. **Unchanged exit criteria, stated
plainly: the DEC-09 field proof (a demonstrated real WireGuard
handshake on the owner's machines) and the DEC-02 Windows parity
run remain owner-session work and are still outstanding; the
hosted console remains built and NOT deployed; the Mac
activation steps (app Full Disk Access, the abuse.ch Auth-Key,
ClamAV install, the pf/DNS admin steps) remain the path from
70/100 to 100.**

## Gantt (Plan of Record)

```
Phase                     W1        W2        W3        W4        W5
                          Dec28–Jan1 Jan4–8   Jan11–15  Jan18–22  Jan25–29
Wave 1  macOS agent       ██████████ ██████
Wave 1  Owner Req #1                ██████████
Wave 2  Windows agent                         ████████
Wave 3  Honeypot + replay                     ████    ██████
Wave 4  Copilot + scams                               ██████████
Wave 5  Central + closeout                                      ██████████
PM track (all weeks)      ──────────────────────────────────────────────
```

## Leadership Dashboard (specification)

Refreshed weekly; mirrored in the console in later waves.

- **Header:** project name, week number, overall RAG status (set by
  the Project Manager with a one-line reason — never auto-green).
- **Milestones:** M1–M5 with plan date, forecast/actual date, status.
- **Delivery:** tickets by epic (done / in progress / blocked); burn-up
  across the five weeks.
- **Risk and blockers:** top five RAID risks by exposure; blocker board
  with age in days (amber at 2 days, red at 4).
- **Product KPIs (from the agent's real data):** devices protected;
  alerts by severity; items quarantined; feed freshness in hours per
  feed; detection test pass rate; false-positive rate; mean time to
  respond to a critical alert.
- **PM KPIs:** decisions awaiting the owner (count and oldest age).
