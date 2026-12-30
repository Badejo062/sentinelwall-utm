# Distribution Plan: SentinelWall UTM

**Unified Threat Management**

**Project Manager:** Tope Badejo
**Document:** Distribution readiness (Stage 6), December 29, 2026
**Style:** APA (7th ed.); Times New Roman is the document font standard (DEC-03)

## 1. Purpose and Current State

This document records how SentinelWall UTM reaches people's
computers, what is ready today, and — stated plainly — which gates
only the owner can open. Nothing in this document promises store
availability. Store listings happen when the platform holders
approve them, and two of the approvals below are entitlement
decisions Apple and Microsoft make, not checkboxes.

Ready today, with no one's paid account:

- The macOS app bundle (`app/build_app.sh`) and per-user installer
  (`app/install.sh`): open the app, sign in once, and the computer
  enrolls itself (DEC-05).
- A drag-to-Applications disk image (`app/make_dmg.sh`): the
  install story is *open the image → drag SentinelWall into
  Applications → open the app → sign in*.
- The Windows application (Wave 2, built December 29, 2026): a
  staging assembler, a per-user install/uninstall pair
  (`install_windows.ps1` / `uninstall_windows.ps1`, no admin, with
  Startup-folder auto-start), a pythonw launcher, and an MSIX
  manifest carrying real values with only the two Partner Center
  identity placeholders marked (`app/windows/`).

## 2. macOS — Direct Download (the Guaranteed Route)

The route that does not depend on any entitlement decision is a
notarized direct download from the project's own site/GitHub.

### 2.1 What stands between today and a warning-free install

Today's build is ad-hoc signed. macOS therefore shows a one-time
"unidentified developer" step (right-click → Open) on first launch.
Removing it takes two things, in order:

1. **Apple Developer Program enrollment — $99/year, the owner's
   purchase, pending the owner's decision.** This is a personal
   purchase by Tope Badejo; nobody else can or should make it.
2. **Developer ID signing + notarization.** With the enrollment,
   the build is signed with a Developer ID certificate and
   submitted to Apple's notary service; a clean notarization
   ticket is stapled to the disk image. From then on, first open
   is a plain double-click with no warning.

Until step 1 happens, the honest state is: install works, with
the one-time right-click step, and every script and document in
this repository says so.

### 2.2 The Mac App Store reality

A Mac App Store edition is an *entitlement application*, not a
plan of record, for concrete technical reasons:

- App Store apps run in the App Sandbox. SentinelWall's core
  capabilities — packet filtering (pf), DNS control, and
  endpoint-security monitoring — do not fit inside the sandbox.
- The relevant capabilities sit behind Apple-granted entitlements
  (Endpoint Security; Network Extension providers such as DNS
  proxies and content filters). Apple grants these on application,
  per use case, and can decline.
- An App Store edition would therefore be a reduced or re-shaped
  product whose exact feature set depends on Apple's answers.

**Accordingly: Mac App Store availability is not assured, and no
project document may say otherwise.** The guaranteed route is
§2.1. If the owner later chooses to apply for the entitlements,
the application is a separate project phase with its own outcome
risk.

## 3. Windows — Microsoft Store

### 3.1 The route

Windows distribution is planned as an MSIX package submitted to
the Microsoft Store:

1. **Partner Center developer account — about $19 one-time for an
   individual registration, the owner's purchase, pending the
   owner's decision.** (Company accounts cost more; the individual
   account fits this project.)
2. Reserve the name "SentinelWall UTM" in Partner Center; the
   package identity and publisher ID issued there fill the
   placeholders in `app/windows/AppxManifest.xml`.
3. Package the Windows application (Wave 2 — built December 29,
   2026) as MSIX on a Windows machine (`app/windows/MSIX.md`),
   and upload.
4. **The Store signs the package** with the publisher certificate;
   no local code-signing certificate purchase is needed for Store
   distribution.
5. Microsoft certification/review. Store editions then update
   automatically through the Store.

### 3.2 Review risks, stated honestly

- A UTM needs capabilities Microsoft treats as restricted —
  full-trust execution, and network/packet-filtering capabilities
  beyond a normal app's. Restricted capabilities require written
  justification during submission and can be refused.
- The Windows application exists (Wave 2, built December 29,
  2026), but there is still nothing submittable today, and this
  document does not pretend otherwise: what remains is the
  Partner Center identity (the manifest's only two placeholders),
  the logo assets, a packaged Python runtime decision, and the
  `makeappx.exe` packaging step itself, which runs on a Windows
  machine.

## 4. Auto-Update

- **Store editions** (if and when they exist) update through
  their stores. Nothing to build.
- **Direct-download macOS:** the standard answer is a
  Sparkle-class updater framework. Sparkle is a third-party,
  non-standard-library integration with its own appcast hosting
  and signing (EdDSA update keys). It is recorded here as a
  **future integration — flagged, scoped, and deliberately NOT
  built in Stage 6.** Until it exists, updating a direct-download
  install means installing the newer disk image over the old app;
  the data directory (device record, vault, settings) is separate
  from the app bundle and survives replacement.
- **Direct-download Windows:** the direct install exists (Wave 2:
  `install_windows.ps1`). No updater framework is built for it;
  updating means running the newer staging tree's
  `install_windows.ps1` over the old install — the data directory
  (`%LOCALAPPDATA%\SentinelWall`) is separate from the program
  files and survives, exactly as on macOS.

## 5. Store-Readiness Checklists

### 5.1 macOS — direct download (guaranteed route)

| Item | State |
|---|---|
| Account needed | Apple Developer Program (owner) |
| Cost | $99/year — owner's purchase, decision pending |
| Signing | Developer ID certificate (after enrollment) |
| Notarization | Apple notary service, per release |
| Entitlements | None required for direct download as built |
| Review risks | Notarization malware scan only; no editorial review |
| What we can submit when | The day enrollment is active: sign + notarize the existing .dmg |

### 5.2 macOS — Mac App Store (entitlement application)

| Item | State |
|---|---|
| Account needed | Apple Developer Program (same as §5.1) |
| Cost | Covered by the same $99/year |
| Signing | Apple Distribution certificate via Xcode/App Store Connect |
| Entitlements | Endpoint Security and/or Network Extension — Apple-granted, may be declined; App Sandbox constrains the feature set |
| Review risks | High for a UTM: entitlement refusal or a reduced feature set are both realistic outcomes |
| What we can submit when | Only after entitlement answers arrive; availability is **not assured** |

### 5.3 Windows — Microsoft Store

| Item | State |
|---|---|
| Account needed | Microsoft Partner Center (owner) |
| Cost | About $19 one-time (individual) — owner's purchase, decision pending |
| Signing | By the Store, with the publisher certificate |
| Entitlements | Restricted capabilities (full trust; network filtering) need justification at submission |
| Review risks | Certification + restricted-capability review; refusal possible |
| What we can submit when | The Windows application is built (Wave 2); submittable after the Partner Center identity fills the manifest's two placeholders, logo assets exist, and the package is built with makeappx.exe on the owner's Windows machine |

## References

Apple. (n.d.). *Apple Developer Program*. https://developer.apple.com/programs/

Apple. (n.d.). *Notarizing macOS software before distribution*. https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution

Apple. (n.d.). *Endpoint Security*. https://developer.apple.com/documentation/endpointsecurity

Apple. (n.d.). *Network Extension*. https://developer.apple.com/documentation/networkextension

Microsoft. (n.d.). *Open a developer account in Partner Center*. https://learn.microsoft.com/en-us/windows/apps/publish/partner-center/open-a-developer-account

Microsoft. (n.d.). *MSIX package format*. https://learn.microsoft.com/en-us/windows/msix/package/package-overview

Sparkle Project. (n.d.). *Sparkle: A software update framework for macOS*. https://sparkle-project.org/
