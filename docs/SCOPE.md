# Scope Statement: SentinelWall UTM

**Unified Threat Management**

**Project Manager:** Tope Badejo
**Version:** 1.0 — December 28, 2026

## In Scope

### Wave 1 — Device Zero (macOS agent + local console)

- Endpoint agent (Python) with enrollment by IP address, MAC address,
  and device ID; per-device token; SQLite event/alert/audit store.
- Firewall driver: macOS pf anchor management (generated rules;
  application only on the owner's Mac, with admin, at install).
- Local DNS sinkhole (Pi-hole model on one machine; Pi-hole, n.d.)
  loading StevenBlack and URLhaus domain lists plus per-device policy
  domains, with a console query log.
- Connection monitor (lsof snapshots) with IDS rules v1: RAT relay
  detection, known-bad IP matching, port-scan pattern.
- Antivirus layers: SHA-256 verdicts against a local MalwareBazaar
  hash set; ClamAV signature scanning with graceful absence handling
  (Cisco Talos, n.d.).
- On-arrival scanning of watched folders (Downloads/Desktop/Documents).
- Owner Requirement #1: malicious-PDF pipeline (Stevens, 2020),
  four-layer RAT guard (MITRE, 2024), TCC permission watch, and the
  quarantine vault with Restore/Delete and a full manifest.
- Console v1: Dashboard (device card, risk score), Alerts, Quarantine,
  Policies (including the scoped natural-language rule compiler),
  Feeds, DNS log.
- Project management track: charter, this scope statement,
  architecture, RAID log, five-week schedule, Jira ticket list, and
  the living record.

### Later Waves (planned, not in Wave 1 scope)

- Wave 2: Windows agent parity under the same test script.
- Wave 3: Cowrie honeypot integration and attack replay.
- Wave 4: Copilot verdicts, lookalike/NRD checks, anomaly baselines,
  compliance snapshot export.
- Wave 5: Hosted central console; portfolio packaging.

## Out of Scope (explicit)

- **TLS content inspection.** No man-in-the-middle root CA is installed
  or contemplated; the platform inspects domains, IPs, metadata, and
  files.
- **Kernel pre-execution blocking.** The Apple Endpoint Security
  entitlement requires a paid developer account and Apple's approval;
  detection in v1 is on-arrival (seconds), and is labeled as such.
- **Whole-network protection from a laptop agent.** The agent protects
  its own machine. Whole-home coverage would require a gateway
  position (a dedicated OPNsense device), considered only in Wave 5.
- **Silent mailbox monitoring.** Spoofing checks run on content the
  owner submits and on what the endpoint observes; a mail API
  integration is a Wave 4 decision for the owner.
- **Any spend.** Waves 1–4 are $0: open-source components and free
  feeds only.

## Constraints and Assumptions

- The owner's MacBook Air M2 is the primary test bed; the owner is
  available for steps only he can perform (admin password, permission
  grants, account sign-ups), batched into single asks.
- SIP remains enabled at all times; no design element requires
  disabling it.
- Free feeds remain free for personal/portfolio use for the project's
  duration; license limits (e.g., OpenPhish personal-use terms) are
  recorded in the RAID log.

## References

Cisco Talos. (n.d.). *ClamAV: Open-source antivirus engine*.
https://www.clamav.net/

MITRE. (2024). *Remote access tools: ScreenConnect (T1219.002)*.
MITRE ATT&CK. https://attack.mitre.org/techniques/T1219/002/

Pi-hole. (n.d.). *Pi-hole documentation*. https://docs.pi-hole.net/

Stevens, D. (2020). *pdfid: Triage of malicious PDF documents*.
https://blog.didierstevens.com/programs/pdf-tools/
