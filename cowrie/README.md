# Cowrie Honeypot Bundle — SentinelWall UTM

**Unified Threat Management** · Project Manager: Tope Badejo

This folder is the repo-managed Cowrie configuration bundle for
SentinelWall Wave 3. It contains no Cowrie code and no sample
sessions: Cowrie is a separate open-source project
(https://github.com/cowrie/cowrie), installed and run by the owner.

## How the integration works

1. The owner installs Cowrie on a machine and merges
   `cowrie.cfg.snippet` into Cowrie's `etc/cowrie.cfg`, which makes
   Cowrie write its JSON event log to `log/cowrie.json` inside the
   Cowrie install.
2. In the SentinelWall console (Honeypot page), the owner sets the
   path to that `cowrie.json` file.
3. SentinelWall's importer (`sentinelwall/cowrie.py`) reads new log
   lines and turns real honeypot events into console alerts:
   failed logins, a successful login, and commands typed in the
   fake shell. Lines are imported once (the importer tracks its
   position in the file); nothing is invented — with no log file at
   the configured path, the Honeypot page reports **not connected**.

## Safety notes

- Whether Cowrie listens only on the LAN or faces the internet is
  the owner's decision (build plan §9); this bundle takes no side.
- A honeypot is a decoy: it must never hold real credentials, real
  files, or a route into the real network.
