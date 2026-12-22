# Foundation Transaction 014 — Shared presentation components

**Status: functional portable components and platform-oriented source/logic tests; target acceptance pending.** Base [013](013-OFFLINE_SYNC_AND_ENCRYPTED_STORAGE.md), main `dde24173d7c67c15cfeb54c60564d14393ba8eb0`. Development 0.1.0-dev.14.

- Web: LFC-owned public and staff route registries, fixed internal paths, stateful navigation, explicit availability and suspend/resume/close, escaped heading, semantic navigation/main/heading, skip link, current route and status. Public cannot navigate staff; unavailable staff shell contains no protected heading or navigation. No application data rendered, no client-side security authority.
- Desktop: C++20 portable staff-only view model; explicit unavailable state, lifecycle, navigation, DPI-responsive compact layout and accessibility title. Suspension and loss of availability clear protected state, resume does not restore access automatically. No native Windows UI or EXE.
- Mobile: Java portable public route/lifecycle model with configuration/font scale, lifecycle, status and accessible title. Public route survives configuration or suspension, connectivity must be refreshed. Android audience approval remains pending; no protected functions or data, APK or Android SDK.
- All components are LFC source. GNU C++ and OpenJDK are nonbundled essential test tools, recorded in dependency inventory. No outside application framework. Browser/OS accessibility must be implemented and verified by owning application; provider permission check remains authoritative.

## Verification

`python scripts/check.py` runs existing Python and Node checks, four additional Node semantic/navigation tests, a compiled C++ desktop logic test and a compiled Java mobile logic test plus deterministic Python package checks. Local compile with GNU 14.2.0 C++20 and OpenJDK 21.0.13.1; the local JDK module compiler works without a standalone javac wrapper, and its packaged release-symbol table is unavailable, so compilation targets the observed JVM without claiming Android/older Java compatibility. Browser executable unavailable; official headless download returned HTTP 403. No bypass, no screen reader/device claims. Actual target UI accessibility keyboard/focus, assistive technology, lifecycle and device acceptance remains **open** in Website, Windows and Android. No production deployment, external service or GitHub Actions.

## Next

015 build/package/signing/release utilities; keep portability and target acceptance separate. Source rollback via reviewed revert; no stored user records or data migrations introduced.

Local full check passed: **166 Python tests, 11 Node tests, C++ and Java executable test suites**, deterministic zipapp SHA-256 `d43f887c24664bd2029dc95de2e7b1c3b6cb12939d410da4d7a18b9b10d899fd`. No Actions.
