# MSIX Packaging — Windows Application Built (Wave 2)

**SentinelWall UTM — Unified Threat Management**
Project Manager: Tope Badejo

**Status: the Windows application is built (Wave 2, December 29,
2026); MSIX packaging itself is not done.** The platform layer, the
launcher, and the per-user install/uninstall scripts all exist and
are tested in the shared suite. What remains for a Store package
is packaging mechanics on a Windows machine plus the owner's
Partner Center identity values — listed step by step below. Nothing
here can be submitted to the Microsoft Store until those steps run;
this document never claims otherwise.

## What exists here

- `AppxManifest.xml` — the package manifest with real values
  (product name, version 0.2.0.0, publisher display name, the real
  `SentinelWall.cmd` entry point). The **only** placeholders left
  are the two Partner Center identity values (package identity
  name, publisher ID), marked in the file.
- `build_windows_app.py` — assembles the full Windows application
  staging tree (engine + console + launcher + install/uninstall
  scripts + this manifest). It builds no MSIX by itself.
- `install_windows.ps1` / `uninstall_windows.ps1` — the direct
  (non-Store) install path, per-user, no admin.
- `README.md` — the Windows application overview and install
  instructions in plain words.

## Packaging steps (remaining)

1. Reserve the app name in Partner Center (owner's account;
   one-time developer registration, about $19 for an individual —
   the owner's purchase, on the owner's decision).
2. Fill the two manifest placeholders from Partner Center (package
   identity name, publisher ID). Everything else in the manifest
   is already real.
3. Decide the packaged Python runtime: the direct install runs on
   the machine's Python 3.11+; an MSIX package must carry its own
   runtime (embeddable Python or a frozen build) — an owner
   packaging decision, made at packaging time.
4. Provide the Store logo assets named in the manifest
   (`Assets\StoreLogo.png`, `Square150x150Logo.png`,
   `Square44x44Logo.png`).
5. Package with the Windows SDK's `makeappx.exe`, or the MSIX
   Packaging Tool, into an `.msix` (or `.msixbundle`) — on a
   Windows machine; `makeappx.exe` does not exist in the build
   sandbox.
6. Upload the package in Partner Center. **The Store signs the
   package with the publisher certificate** — no local certificate
   purchase is needed for Store distribution.
7. Microsoft certification/review runs; restricted capabilities
   (full trust, and any packet-filtering/DNS capabilities the UTM
   needs) require justification and may be refused — see
   `docs/DISTRIBUTION.md` for the honest review-risk picture.

## Updates

Store editions update through the Microsoft Store automatically.
There is nothing for the owner to build or host for updates on
this path. Direct (non-Store) installs update by re-running
`install_windows.ps1` from a newer staging tree.
