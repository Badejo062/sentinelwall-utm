# Project Charter: SentinelWall UTM

**Unified Threat Management**

**Project Manager:** Tope Badejo
**Charter date:** December 28, 2026
**Project duration:** Five weeks (December 28, 2026 – January 29, 2027)

## Purpose

SentinelWall UTM is a unified threat management platform that lives on
the endpoint it protects. The benchmark of the top 10 products in the
United States UTM category showed that every incumbent is a gateway
appliance: protection stays at the network edge when the laptop leaves,
and the recurring cost is a security subscription of roughly $270 to
$900 or more per year (Cysoro, 2026). No major vendor sells a UTM that
resides on the endpoint itself. SentinelWall UTM fills that gap for a
single owner and small teams: a Python agent on each Mac or Windows
machine, enrolled to a console by IP address, MAC address, and device
ID, applying per-device policies across five engines — firewall,
intrusion detection, intrusion prevention, antivirus, and content/DNS
filtering — fed by live, free threat intelligence.

The project is personal in origin. On December 25, 2026, a
screen-connect scam document reached the project owner; he declined
it. SentinelWall UTM productizes the defense against that attack class:
malicious-PDF detection, remote-access-tool (RAT) guarding, and a
quarantine vault, all verifiable on the owner's own MacBook Air M2,
which serves as the first enrolled device ("Device Zero").

## Objectives

1. Enroll Device Zero and demonstrate firewall and DNS enforcement on
   it (Milestone M1).
2. Verify Owner Requirement #1 on Device Zero: a malicious-pattern PDF
   is caught and quarantined; RAT installation, connection, and
   permission grants alert in real time (Milestone M2).
3. Achieve Windows parity under the same test script (Milestone M3).
4. Demonstrate end-to-end scam-pattern verdicts and a compliance
   snapshot export (Milestone M4).
5. Ship a hosted central console and a complete project closeout
   record (Milestone M5).

## Success Criteria

- Every wave's test evidence is filed and linked through the
  traceability chain: Smartsheet task → Jira ticket → GitHub commit →
  test evidence.
- Total build and run cost for Waves 1–4 is $0 (open-source components
  and free feeds only).
- Every capability claim in the console is accurate; limits (no TLS
  content inspection; on-arrival rather than kernel pre-execution
  scanning) are labeled in the product itself.

## Stakeholders

| Stakeholder | Role in this project |
|---|---|
| Tope Badejo | Project Manager and product owner; all owner decisions |
| Marcus Webb | Dev Lead — agent architecture, pf/DNS drivers, code review |
| Priya Raman | Security Engineer — detection rules, RAT guard, TCC audit |
| Sofia Marchetti | Threat Intelligence Analyst — feed integrations, lookalike/NRD checks |
| Daniel Osei | QA Lead — test plans, per-wave test evidence, release sign-off |
| Jenna Park | Console Engineer — console UI, quarantine vault UX |
| Andre Boateng | Technical Writer — compliance snapshots, documentation |

Team members other than the Project Manager are the project's named
team personas of record, to whom work is assigned on the project
boards; external communications describe the product and the Project
Manager's work only.

## Authority and Constraints

The Project Manager approves scope changes, GitHub pushes, and
deploys. Work that only the owner can perform (account sign-ups,
passwords, permission grants on his Mac) is batched into single asks.
Installing the agent on the owner's Mac is a separate, later step
performed with him present; nothing in this charter authorizes changes
to his machine without him.

## References

Cysoro. (2026). *Best UTM firewall: Top unified threat management
solutions compared*. https://www.cysoro.com/blog/best-utm-firewall/

MITRE. (2024). *Remote access tools: ScreenConnect (T1219.002)*.
MITRE ATT&CK. https://attack.mitre.org/techniques/T1219/002/
