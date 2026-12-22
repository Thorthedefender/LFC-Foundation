# LFC coordinated local development release R2 — 2026-12-22

**Status:** synthetic local development candidate, not Pi bench-approved, final owner-accepted or production. Supersedes the earlier *local development artifact set* for further validation; the prior signed set is retained as historical rollback/test evidence. No GitHub Actions. Separate disposable test key pair and fresh sequence 1; no upgrade continuity with previous test signing keys.

- Release ID: `7229df86-7614-46c3-acc6-bfbb0157756d`; profile test, channel development-test, Linux x86_64/CPython 3.12, expiry `2026-12-23T18:53:43.000Z`.
- Full signed manifest SHA-256: `a25322ac8872468197157718da7c4328b61970c789903221eb40b2580c685010`.
- Ed25519 independently supplied test public key SHA-256: `2b9f84c1a10bfe61afd237752120da3fb716d5025a28e9a9d820e01f73aa135d`.
- Separate P-256 companion public point SHA-256: `ccd93e12c8cfc1693970404874b3a5b06dd42c9c89d48ada01fee1d8f72b2623`. Both test private keys destroyed.
- All four distinct signed native receipts are bound to the full exact manifest and evidence; Ed25519 and P-256 companion signature verified. No artifact may be treated as OS installer authorization; native fixture checks fetch metadata only.

| Lane | Version | Exact source commit | SHA-256 |
|---|---|---|---|
| foundation-core | 0.1.0-dev.21 | 4e51f7d9b8879f00fb26ca36579f277453e1b7e2 | 82cb4dbd02bad5912f2784e9e9e3344da4f83ce6cb698485f5ca2099f22dfd9b |
| foundation-shared | 0.1.0-dev.21 | 4e51f7d9b8879f00fb26ca36579f277453e1b7e2 | 3ab9d767315d684b865606b8fa144332ad5144f34b3aa561c0015f80a3fd5191 |
| foundation-legacy-core | 0.1.0-dev.18 | b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8 | 3d7fed1818023b65822916550f2f2d982a778fd0f3fe56d5b3a673f453676999 |
| foundation-legacy-shared | 0.1.0-dev.18 | b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8 | 8a494a29863d56667c82d8b5f9e93d4c8cfb8758b339cb8e64c7cf1c14a4ffe3 |
| staff-service | 0.1.0-dev.20 | 74b597d63590f774fb79ee3ed4f4291f64f6da33 | 516e4eba29eed19a52220d1ec074fd3ab7aeab811cb1c0df9e63fc13538e6799 |
| registration-service | 0.1.0-dev.20 | 5c5db32af3bca54e14401e4255a6f16e8a1774f8 | 6de9cac8d8c28f7bb42d3f1a2ea5f48f19fe0ddda49ebf0af91d0c1ad99ed08b |
| website-service | 0.1.0-dev.15 | 5590d91ca4ff958c7376ae790af1963d8b78ad45 | 53dfa5b5287756f6a45c5daef100284e051d424e5ab5f61ec061a1b87cdf1eb5 |
| owner-service | 0.1.0-dev.10 | 9657ef78fa85f0edf4914ef4c5509b1048c01411 | d3795f71f2a15f88aa10198a7a7c4cc58d654f53473e56bfb29605d4a95c698c |
| staff-windows | 0.1.0-dev.13 | d925b57d854d4ce53b9cf90fcfbfed4f8613da7c | 67303c7a253502b1f4cedb303bdeeb21a215de1d05b9cd827a9efcaa7bd869c5 |
| attendee-staff-android | 0.1.0-dev.13 | 6dc9e6c64fd8d10250bf83244fe7e9487322962e | 3551a04e7b32863028a12a606ecffe8e70569cc9cb650037c7969fab5a7f4551 |
| owner-windows | 0.1.0-dev.5 | c6ead931e393f7ee9901da7a90266924e161a648 | e4c6a1c775f7bd54d20fb28865ba78a6d6d5c982cfb7075a1c293167b4c6cd71 |
| owner-android | 0.1.0-dev.5 | c6ead931e393f7ee9901da7a90266924e161a648 | d57dccb4e099842ebe93a29d392a36f3fe81e7e442cbe7fc1598dc5202fed0a7 |

Foundation dev.27 updater is separately signed bootstrap, not a required central runtime or replacement for dev.21 and dev.18. Exact bootstrap source 5c1b4f4cdc426f113b734c5b6f82d95749dd8289; PYZ SHA-256 28edaf4c899ad7b65e5a02847265fcba7a24540a13f6f2c97b95e76ac907f601; shared ZIP SHA-256 65f66f2dcd98cd30303393d88c0a0e9012d09d640e472b430444b26877341430.

## Validation
- Foundation 020.03–020.07: locked redacted current/pending/blocked status, fixed scoped provider, bounded periodic pull, native signed receipt independently verified in 168 cross-language cases and real local TLS metadata-only cases; Windows actual CNG/WinHTTP target compile and Java platform verification, no native physical execution. Both owner clients dev.5 read actual scoped update status and independent signed offers, and deny opposite lane, failed trust and unavailable provider.
- All updated Windows and Android default builds repeated byte-identical from reviewed source; distinct configured synthetic fixture builds. No default channel or credentials configured. Signed disposable APK smoke is separate, with distinct fresh test certificates and no upgrade continuity. Exact artifact hashes above refer to unsigned default APKs, not signed installation identity.
- All six consumer groups passed the updated exact-source [current cohort harness](../scripts/check_current_cohort.py): Staff and Registration owning services, actual Website desktop/mobile Chrome browser checkout/badge/finance and duplicate check-in, Windows paired-provider session/console/encrypted offline recovery, Android actual QR/attendee/staff/public content, and Master actual Staff/Reg synthetic paid summary and partial outage in both portable native clients. Temporary test-fixture expected artifact hashes/migration numbers only; runtime source and exact contract byte checks unchanged. Actual signed final x64 cohort downloaded and staged, four separately owning packaged service diagnostics healthy, encrypted backup and isolated restore continuity, injected failed activation rolled back to prior known-good and sequence replay denied. Prior different-version synthetic worker failure drill remains separate. No real data or physical bench claim.

## Hardware gate
Run the read-only ABI-aware Pi preflight and return the JSON. The current cohort is x64 only, not an ARM installation; match actual board/kernel/userspace bitness, Python build platform/multiarch and libc, source/build exact offline wheel set on a matching environment. Keep optional Pillow media separate until the target wheel is validated, particularly on ARMv7; do not ask Thor to compile it on the Pi. Actual direct-network test topology, physical native device/peripheral/OS signer continuity, test staged installer and owner product review are separate. No production rollout until explicitly approved following bench acceptance.
