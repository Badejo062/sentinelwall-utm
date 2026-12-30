# Windows Application: SentinelWall UTM

**Unified Threat Management**

**Project Manager:** Tope Badejo
**Status:** Built (Wave 2, December 29, 2026) — the Windows
application exists and is covered by the shared test suite in the
build sandbox. The DEC-02 parity run on the owner's actual Windows
machine is still pending; parity is claimed only when the same
suite passes there (see `docs/LIVING_RECORD.md`).

## What this folder is

Owner decision DEC-05 (December 29, 2026) settled that SentinelWall
UTM ships as a packaged application on both platforms, and that the
Windows build is an application from the start rather than a
Terminal-driven setup. Wave 2 built it:

- `build_windows_app.py` — assembles the application staging tree:
  the shared engine (`sentinelwall/` + `console/`) plus the Windows
  entry points below, with a `--dry-run` mode. It builds no MSIX
  and signs nothing (see `MSIX.md`).
- `SentinelWall.cmd` — the Windows counterpart of the macOS bundle
  executable. It starts `sentinelwall_launcher.py` under
  `pythonw.exe` so no console window appears (falling back to
  `python.exe` with a window if pythonw is not on PATH).
- `sentinelwall_launcher.py` — the no-console entry point; it hands
  off to the shared first-run launcher (`sentinelwall.launcher`):
  first run shows the sign-in/enrollment screen, later runs open
  the console on the protected dashboard.
- `install_windows.ps1` — per-user install, **no administrator
  rights**: copies the staged app to
  `%LOCALAPPDATA%\Programs\SentinelWall`, writes a Startup-folder
  entry so SentinelWall starts at sign-in, and creates a Start Menu
  entry. `-DryRun` prints every action and changes nothing.
- `uninstall_windows.ps1` — removes the Startup entry, Start Menu
  entry, and program files. Data (`%LOCALAPPDATA%\SentinelWall`)
  is kept unless `-PurgeData` is passed.
- `AppxManifest.xml` / `MSIX.md` — the Microsoft Store packaging
  path; the manifest carries real values except the two Partner
  Center identity placeholders.

The Windows engines live in the shared engine, in
`sentinelwall/platform/` (netsh advfirewall driver, netstat
connection monitor, ConsentStore permission watch, ClamAV +
Windows Defender status, WireGuard tunnel-service handling,
MachineGuid device identity) — see `docs/ARCHITECTURE.md`.

## Install it (plain words)

1. Make sure Python 3.11 or newer is installed
   (https://www.python.org/downloads/ — tick "Add python.exe to
   PATH" during setup). The installer checks and tells you if it
   is missing; a future MSIX package will carry its own runtime.
2. Build the staging tree: `python app\windows\build_windows_app.py`
3. Install: in PowerShell, run
   `app\windows\staging\SentinelWall\install_windows.ps1`
   (or add `-DryRun` first to see exactly what it will do).
4. Open SentinelWall from the Start Menu. The first open shows the
   sign-in screen; signing in enrolls this computer automatically
   (device ID, MAC address, IP address — shown masked, with a
   reveal button, per DEC-07).
5. SentinelWall starts by itself at every sign-in afterwards.

## Honest limits

- No Windows code signing is in place; a direct-download install
  will show the standard SmartScreen "unrecognized app" prompt
  until a signing certificate exists. That is stated here, not
  hidden.
- The staged application runs on the machine's Python 3.11+;
  embedding a runtime is a packaging-step decision (see MSIX.md).
- As on macOS, file protection is on-arrival scanning, not kernel
  pre-execution blocking, and there is no TLS content inspection.
- The parity gate (DEC-02) is not yet passed: the shared suite is
  green in the build sandbox; the same suite still has to run on
  the owner's Windows machine before parity is claimed.
