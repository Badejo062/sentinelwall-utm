# MSIX Packaging — Groundwork (Stage 6)

**SentinelWall UTM — Unified Threat Management**
Project Manager: Tope Badejo

**Status: groundwork only.** The Windows engine is Wave 2 scope and
does not exist yet; nothing in this folder can be submitted to the
Microsoft Store today. This document maps the path so the work is
ready when the engine is.

## What exists here

- `AppxManifest.xml` — a manifest **template**. Every placeholder
  (`__LIKE_THIS__`) must be replaced with real values from the
  owner's Microsoft Partner Center account at packaging time.
- `build_windows_app.py` — the Wave 2 staging assembler (layout
  only; produces no installer).
- `README.md` — the Windows packaging plan from the DEC-05 wave.

## Packaging steps (when Wave 2 exists)

1. Reserve the app name in Partner Center (owner's account;
   one-time developer registration, about $19 for an individual —
   the owner's purchase, on the owner's decision).
2. Build the Windows agent as an application (Wave 2), producing
   the executable the manifest points at.
3. Fill the manifest placeholders from Partner Center (package
   identity, publisher ID, publisher display name, version).
4. Provide the Store logo assets named in the manifest.
5. Package with the Windows SDK's `makeappx.exe`, or the MSIX
   Packaging Tool, into an `.msix` (or `.msixbundle`).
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
this path.
