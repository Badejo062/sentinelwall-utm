# Windows Packaging Plan: SentinelWall UTM

**Unified Threat Management**

**Project Manager:** Tope Badejo
**Status:** Groundwork only (December 29, 2026) — not a finished
Windows application.

## What this folder is

Owner decision DEC-05 (December 29, 2026) settled that SentinelWall
UTM ships as a packaged application on both platforms, and that the
Windows build (Wave 2) is an application from the start rather than a
Terminal-driven setup. This folder lays the packaging groundwork for
that build:

- `build_windows_app.py` — assembles the same source layout the
  macOS bundle uses (`sentinelwall/` + `console/` beside a launcher)
  into a staging folder, with a `--dry-run` mode. It builds no
  installer.
- `SentinelWall.cmd` (generated into the staging folder) — the
  Windows counterpart of the macOS bundle executable: it runs
  `sentinelwall.launcher`, which starts the agent and console if
  needed and opens the console window. The launcher module is shared
  code, identical on both platforms.

## What Wave 2 still has to build

Stated plainly, so the groundwork is never mistaken for the product:

1. **Windows agent engines** — Windows Firewall rule driver, Defender
   status and scan integration, Event Log watchers, and the TCC-watch
   counterpart. (Enrollment is already dual-platform: the enrollment
   module reads the Windows MachineGuid as the device ID.)
2. **A Python runtime story** — an embedded Python distribution or a
   frozen executable, so the app installs on a machine with no Python.
3. **An installer** — Inno Setup or NSIS, producing a standard
   per-user installer with an uninstaller, plus a scheduled-task or
   startup entry for auto-start (the LaunchAgent counterpart).
4. **The parity gate (DEC-02)** — the same test script runs on the
   owner's MacBook and Windows machine; the wave is not done until
   the results match.

## Honest limits

- No Windows code signing is in place; a direct-download installer
  will show the standard SmartScreen "unrecognized app" prompt until
  a signing certificate exists. That is stated here, not hidden.
- As on macOS, file protection is on-arrival scanning, not kernel
  pre-execution blocking, and there is no TLS content inspection.
