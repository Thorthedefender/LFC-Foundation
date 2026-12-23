# R2 current coordinated development checkpoint — 23 December 2026

**Local synthetic development only, not a physical or production release.**
Thor paused physical testing. No GitHub Actions were run or triggered. All
providers and native clients remain independently owned; ordinary Android22
is retained unchanged at Thor's direction. The historical R14 physical kit,
Foundation59 attendance seq4 and earlier Level0 seq3 remain distinct.

## Exact signed local x64 cohort

- Channel: `bench-fixture-test`, host: `linux-x86_64-cpython312`, sequence 5.
- Release ID: `da48c089-5375-4643-a912-0fee2032df36`.
- Manifest SHA-256: `c2bd49c58cc0b2940646630ec45e20a7b430d935c37e9f47ef974cd751b67633`.
- Ephemeral Ed25519 test public-key SHA-256:
  `fc907c8fd312c0ab086eeda5ec42d0ce7eae28bebae51f885116e1d0a2263606`.
- Ephemeral P-256 companion public-key SHA-256:
  `8c643e12bfadd80e20cf317b3e0677fb803bda7e16380db61937790aac4b5459`.
- All four noninstalling native offer receipt lanes and companion signatures
  independently verified. No native production signatures or private signer
  material retained.

| Lane | Version | Merged source SHA | SHA-256 |
|---|---|---|---|
| foundation-core | 0.1.0-dev.60 | `3778ff94afa92e5833d7b89a97939f2959c2dfd1` | `8998835b44db4cda9086d5e6d07a3d1b1417f9894dac7f99857d935cd9d1db44` |
| foundation-shared | 0.1.0-dev.60 | `3778ff94afa92e5833d7b89a97939f2959c2dfd1` | `0a38d9cb64eef5a58b76c9fcb460b21e279e08dd05127f6002ed740cd01da9c6` |
| foundation-legacy-core | 0.1.0-dev.18 | `b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8` | `3d7fed1818023b65822916550f2f2d982a778fd0f3fe56d5b3a673f453676999` |
| foundation-legacy-shared | 0.1.0-dev.18 | `b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8` | `8a494a29863d56667c82d8b5f9e93d4c8cfb8758b339cb8e64c7cf1c14a4ffe3` |
| staff-service | 0.1.0-dev.29 | `1afa530470041a1c06121ca46e0c2f84c362136f` | `5ff7ecdc3154586d0c7a6d5075b00dcb9edf22b52f1dc5276b250ccdad7daa3c` |
| registration-service | 0.1.0-dev.25 | `14e2bb13c24078bee62cc71919617a5a26a58183` | `ef24c96b8335544250001978b570ba1268e3ac7d67f4faf27837b3a77ff36a6e` |
| website-service | 0.1.0-dev.26 | `d5894622d086f1d83ddae6c869bd61b8bc6e686e` | `de7bd37e6c913baa2b89afda3e4733d4d9679a8f4d8acabe600686c95c17bd92` |
| owner-service | 0.1.0-dev.24 | `86b5ec186dc068ec1b80c7ba355b7f891085307d` | `f0190272732242bd7887f6d889adba2c662bb1c0d6069f5c5953a89a73c4f604` |
| staff-windows | 0.1.0-dev.28 | `a63c64273cdf6e35bf0e24d8d2b0f4aeebe7ce5f` | `b0132f045f5d58dfff9b6ca8941be2928922a061f7999fcddf7bf5dd84191a7a` |
| attendee-staff-android | 0.1.0-dev.22 | `4cbb2b625532abac29b56ba36cda66d3e0dbd533` | `55a901b038e5383371cc8f769fc727f6c71f6e606b19f20f0b26f455f17930e0` |
| owner-windows | 0.1.0-dev.19 | `37308c77de0b596ff5ca0002c551cb55c30c7aeb` | `5ab007cb94049792554a625c08e1b9f1d6be7f113c0ed4dd4016e028ab43a909` |
| owner-android | 0.1.0-dev.17 | `37308c77de0b596ff5ca0002c551cb55c30c7aeb` | `3a56410c3a6614b85e9932cb5374d0aed5f442e12a6750c68e2f153fc667b580` |

## Local engineering evidence

- Foundation60 shared contract, exact signed pins and 251 Python checks; native
  portable proof/receipt, TLS and deterministic package tests passed.
- Exact Staff29/Reg25 owning service and Website26 actual desktop/mobile
  protected workflows, signed pin checks and public-only bench TLS passed.
- Staff Windows28 actual portable paired account, attendance, scoped HR,
  finance/desk and offline replay tests passed; native unsigned x64 compile
  and clean merged readback are byte-identical.
- Owner24 explicit bound review and queue, fresh step-up, exact committed
  manifest, durable audit and unknown receipt interlock passed real local TLS.
  Both Master Windows19 and Android17 actual portable bound TLS tests passed
  including changed/expired review, uncertain receipt, reconnect/same-ID
  reconciliation, terminal journal preservation. Clean merged native EXE/APK
  and portable artifacts rebuilt byte-identically.
- Exact current round2-wake account fixture passed 12 serial repetitions.
  Earlier historical supervisor selector remained working. Actual final signed
  local supervisor validated distinct sealed status/wake contexts, both bound
  owner reviews, exact queued request/replay, session lease deferral, the
  ordinary approved-CI policy, durable restart and offline interrupted
  rollback. The separate connected runtime fixture passed simulated CI denial,
  unreviewed-cohort rollback and replay denial. Earlier intermittent fail-closed
  diagnostic attempts are retained in transaction 020.63 evidence, with bounded
  readiness hardening and repeat passes; not physical Pi acceptance.
- Ordinary Android22 paired regression surfaced a fresh signed replacement
  credential at a fixture clock-second boundary; strict validity safely denied
  it. A narrowly scoped regression repair is underway; no ordinary Android
  feature scope expanded. Sequence 5 remains signed development evidence,
  not final product acceptance.

## Owner gates

Actual approved GitHub CI allowlist, signing custody, private Pi 2 architecture
and performance acceptance, device/peripheral acceptance, and separate explicit
production rollout remain deferred. The local wake request is an earlier
ordinary approved-CI check only; it cannot dispatch Actions, select an
unreviewed release, authorize activation, or promote production. On a failed
check the existing safe recovery gate takes precedence. The main branch is not
an approved release channel.

Round 3 objectives remain a draft for Thor in
[the Round 2 plan](DEVELOPMENT_ROUND_2_AND_DRAFT_ROUND_3.md). Canonical
production domain and redirect are still deferred. Test data and all payment
fixtures remain synthetic.


## Sequence 6 — ordinary Android regression-only replacement

The independently reviewed Android23 source `10b45fa3fb078e45c6143db6cf287bf6e800c33d`
repairs only the observed fresh signed replacement receipt fixture clock-second
boundary. Strict generic badge validity, signature/scope/device/revision and
encrypted recovery remain unchanged. The exact new ordinary Android APK SHA-256
is `f0f05ab70a2f7e32b0159ac68098a0faa70ab302dda501b16a3e038d94055d5e`;
portable JAR SHA-256 is `756d50f2c9b62a24d2a867bd6c47deab56e739e70bef9b662925739b9630b2dd`.
Both are byte-identical clean merged readback builds. The new signed local x64
sequence 6 changes only the Android native lane; the sequence 5 current
Foundation60/provider and other client pins remain unchanged.

- Release ID `764ae329-1252-4a6e-873e-e59e8dda6692`
- Manifest SHA-256 `4d8922e67d1add8fe6f6d3513806352afe179f1e530a73c3b5aee5fded3d0725`
- Test Ed25519 public-key SHA-256 `63f3dcf7fe27dd9316ba8e363bd66ad6fcab455742d6d54a39d78f872c84e835`
- All four noninstalling native receipt lanes verified. No private signers saved.
- The actual paired Windows28 and Android23 current one-origin account fixture
  passed signed badge replacement, private scope, exact offline lease/replay and
  reviewed HR. The prior Android22 sequence5 boundary denial remains historical.

Physical testing remains paused, no official signing, Actions or production.
Staff30/31 reviewed department affiliation and Foundation61 newly scoped routes
are a separate development increment; the coherent sequence 6 remains
Foundation60/Staff29 until all new department consumers are repinned and tested.
