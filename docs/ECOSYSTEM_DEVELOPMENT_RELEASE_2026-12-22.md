# LFC coordinated local development release — 2026-12-22

**Status:** local synthetic development tested; hardware and owner product acceptance pending. The signed development-test cohort (sequence 1; Linux x86_64/CPython 3.12) is not a bench-approved or production-approved channel. No GitHub Actions run. Exact cohort release ID 1ce7128d-29b2-4bb0-84aa-007f565a18be; manifest SHA-256 d97415c4ce28586700a0366c3aff643d43832e1ef522966e01c5ebb116720b68, independently supplied disposable test public key SHA-256 8cc9189773d3733e9bdc751f41d4ad27eb08e0e8311f624b17e7bc23085389fd. Validity checked by signed expiry. Private test key destroyed; later bench candidate will need separate approved test trust/signing.

| Lane | Version | Exact source commit | SHA-256 |
|---|---|---|---|
| Foundation runtime current pyz | dev.21 | 4e51f7d9b8879f00fb26ca36579f277453e1b7e2 | 82cb4dbd02bad5912f2784e9e9e3344da4f83ce6cb698485f5ca2099f22dfd9b |
| Foundation current shared ZIP | dev.21 | 4e51f7d9b8879f00fb26ca36579f277453e1b7e2 | 3ab9d767315d684b865606b8fa144332ad5144f34b3aa561c0015f80a3fd5191 |
| Foundation legacy pyz | dev.18 | b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8 | 3d7fed1818023b65822916550f2f2d982a778fd0f3fe56d5b3a673f453676999 |
| Foundation legacy shared ZIP | dev.18 | b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8 | 8a494a29863d56667c82d8b5f9e93d4c8cfb8758b339cb8e64c7cf1c14a4ffe3 |
| Staff | dev.20 | 74b597d63590f774fb79ee3ed4f4291f64f6da33 | 516e4eba29eed19a52220d1ec074fd3ab7aeab811cb1c0df9e63fc13538e6799 |
| Registration | dev.20 | 5c5db32af3bca54e14401e4255a6f16e8a1774f8 | 6de9cac8d8c28f7bb42d3f1a2ea5f48f19fe0ddda49ebf0af91d0c1ad99ed08b |
| Website | dev.15 | 5590d91ca4ff958c7376ae790af1963d8b78ad45 | 53dfa5b5287756f6a45c5daef100284e051d424e5ab5f61ec061a1b87cdf1eb5 |
| Owner service | dev.9 | a5944d03325048d4bdcc8f89d82c7aae8b49e9cf | a110becbc4815063d335f52e6837a28bb15398073e759627325ea21f57d7b23a |
| Staff Windows EXE | dev.12 | eeffd25048c61e86cdb48b13ff72fe997af432c2 | e78f10e217a3fadd52719768477bfab7cff6b089253bbb239cc85d603655d3a2 |
| Attendee/staff APK (unsigned default) | dev.12 | b47fef07737cdc0ab21110d751d4fd438467be99 | 650a119b0e52d2ceba486b9e83382c2bf72caae881beaea6aadbcc550737eea8 |
| Owner Windows EXE | dev.3 | 94c748560a0e92cbdab2a4906b86591ba7a850ee | 46a1bf025c5aeebf45614b51d49db0ad48afbcc7303f0b9bb7e2b3ee9660bbd1 |
| Owner Android APK (unsigned default) | dev.3 | 94c748560a0e92cbdab2a4906b86591ba7a850ee | 36ae70dcc2babd631b6a39def53f126e4e04952f0b10eafd1ab28468d4511500 |

Foundation updater is a separate dev.23 bootstrap, not a mandatory service dependency. Website current fixture source f9769b3e53da88b7a6d15883b4e566a6f7336daf preserves original package bytes. Owner Master packaging docs main 31edac158e08c043d09efa1b6c4970babf7660b7 preserve exact service and client bytes. Historic signed Foundation candidates retain separate trust metadata; no silent upgrades.

## Actual local validation

- All latest exact Staff/Reg owning TLS flows with Reg current migration sequence 1–12; Android public/attendee/staff camera decoded actual Reg rendered badge, online duplicate, encrypted offline lost-ack, revoked device; current website content and signed badge verification.
- Staff Windows current C++ two-provider console/offline/session boundary tests; Website actual desktop and mobile Chrome checkout/receipt/QR, Staff finance/check-in plus editorial/operations/media; Master independent owner Windows/Android lifecycle/rollback, signed synthetic reconciliation and partial outage.
- Tests used exact current provider package hash expectations in **temporary test-only overlays**; original runtime source and contract comparisons preserved. [Reproducible harness](../scripts/check_current_cohort.py).
- The signed test candidate was downloaded/staged over local TLS, all four actual packaged diagnostic services started with separate fresh synthetic stores and correct Foundation pins, healthy ready checks and current no-op. Injected post-start failure in a second locally re-signed same-artifact sequence restored all prior diagnostics and denied replay; actual version-changing synthetic worker test independently verified. Idle observed RSS roughly 24–29 MiB per diagnostic process on x64; **not** Pi2 or full workload measurements.
- Native artifacts are unsigned/default disconnected; separate test-signed manifests for staging, not OS installation authority. Protected fixture builds and official signing are separate steps, with real device/peripheral tests.

## Next acceptance gate: physical Pi 2

Run the read-only [bench preflight](../scripts/bench_preflight.py) on Thor's actual Pi 2. Confirm board revision, OS, ARM ABI, Python 3.12 compatibility, available memory/storage and appropriate pinned target wheels. The x64 signed release is not installable as an ARM-approved release. Prepare fresh ARM-scoped signed fixture release and explicit owner-approved test topology after preflight. Run four-service diagnostic smoke, protected TLS identity/registration/staff/owner workflows, device/peripheral and actual updater rollback under realistic Pi resource limits. Only after Thor accepts the physical bench and separately approves production rollout, prepare the real server topology/issuer/payment policy/network/keys. See [Pi2/auto-update plan](PI2_BENCH_AND_AUTO_UPDATE.md).
