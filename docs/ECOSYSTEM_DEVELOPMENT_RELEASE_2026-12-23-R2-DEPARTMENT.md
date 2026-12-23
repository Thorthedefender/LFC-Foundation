# Round 2 current coordinated department checkpoint — December 23, 2026

**Synthetic local engineering evidence only.** Thor has paused physical testing.
No GitHub Actions were run or triggered; no CI approval, release publication,
physical installation, real accounts/payments or production promotion. Each
repository retains independent ownership. This supersedes the earlier Round 2
wake checkpoint for current development, not prior signed artifacts or final
product acceptance.

## Exact signed sequence 7 test cohorts

The two independently signed manifests contain the same 12 reviewed artifact
lanes. They are separate host-specific witnesses, not interchangeable trust
anchors. The ARM313 candidate's semantic run uses an explicitly isolated x64
mirror; actual ARMv7 hardware/ABI execution is not claimed.

| Target | Release ID | Manifest SHA-256 | Ed25519 test public-key SHA-256 | P-256 test public-key SHA-256 |
|---|---|---|---|---|
| linux-x86_64-cpython312 | `a8980876-26b2-432a-8cd7-ef3dc7cb348e` | `358eb1fc57220ae8eb09565765b2267c1f6a905cd74064812058ff4482a50619` | `892d3f557ea0d3bec428886bb654939c1c3cb75aab2a68463b1ec036e525c78b` | `5b63545cdc1a740de4749afeda41f9b0dbf6787f94969f0baa3d3000d90f57c5` |
| linux-armv7-cpython313 | `6f05ef1a-a39c-46a9-8fe1-219b37778fe2` | `53b87b6a04f93c0d2bce9eed357ce75d468691447e603879556ba5a377d13ecd` | `782faa3e8b9ef3593b39943ada4aa0e69d5a76f56166d053aaa4699bcc06e7d8` | `db75ad43f3a6bfd145b1bd374309c226c3514043621b5a75d43db88398bf65fc` |

Both channel `bench-fixture-test`, sequence 7; all four noninstalling native offers and Ed25519/P-256 companions independently verified. Disposable private signers not retained; neither manifest is an approved CI publication or a reusable production trust anchor.

| Lane | Version | Exact reviewed merged source | SHA-256 |
|---|---|---|---|
| foundation-core | 0.1.0-dev.61 | `63de67653d8ef973398e2a66cf7a8d76d6abf73b` | `b9f5881404ea76a8999d9267ae728d0a853c025e00d2149ee54f7ccfe7c5f7ec` |
| foundation-shared | 0.1.0-dev.61 | `63de67653d8ef973398e2a66cf7a8d76d6abf73b` | `642cf4a73b16472ad05f394afd3e18dfc4d0bd8bb2a60ecf78eaf2244f78882d` |
| foundation-legacy-core | 0.1.0-dev.18 | `b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8` | `3d7fed1818023b65822916550f2f2d982a778fd0f3fe56d5b3a673f453676999` |
| foundation-legacy-shared | 0.1.0-dev.18 | `b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8` | `8a494a29863d56667c82d8b5f9e93d4c8cfb8758b339cb8e64c7cf1c14a4ffe3` |
| staff-service | 0.1.0-dev.31 | `20560c477d6cd4f48e13d5c180b6cf6eb6bfc389` | `234472ef1219533a9d75ac8b25dc8ddf5db167779ad4933b2282316a7303ada1` |
| registration-service | 0.1.0-dev.26 | `5f3f815625e20afcbdf8a9a3228f53c1b802e9f0` | `469fe1f7021a2e3ccd8e8945bc69f78704ea6dc3b43b6eab268974d05ea44758` |
| website-service | 0.1.0-dev.28 | `44db13976606dafbd6e9f168859426d12d7b8600` | `843f414c2da5985e0f806b8e34dfc249023984b57ed589139d82609a1f0632fc` |
| owner-service | 0.1.0-dev.25 | `9c2731ce773e778879737e41e52f4f7a1ce4276a` | `205a0aa1218f4f2087590a34696fcd88c99a6e4347f25f8831430dba4b05980a` |
| staff-windows | 0.1.0-dev.29 | `3393ffd77d55e23440cec5132cb3858ab6ee3c70` | `6b03741d378c68290e419521e6f90e94ac31f35533b8e3dde0b18356da67ed03` |
| attendee-staff-android | 0.1.0-dev.23 | `10b45fa3fb078e45c6143db6cf287bf6e800c33d` | `f0f05ab70a2f7e32b0159ac68098a0faa70ab302dda501b16a3e038d94055d5e` |
| owner-windows | 0.1.0-dev.19 | `4b0859bd2d016cf948eb44ec5e0a3bab4162e509` | `5ab007cb94049792554a625c08e1b9f1d6be7f113c0ed4dd4016e028ab43a909` |
| owner-android | 0.1.0-dev.17 | `4b0859bd2d016cf948eb44ec5e0a3bab4162e509` | `3a56410c3a6614b85e9932cb5374d0aed5f442e12a6750c68e2f153fc667b580` |

### Additional portable witnesses

| Artifact | SHA-256 |
|---|---|
| lfc-android-portable-0.1.0-dev.23.jar | `756d50f2c9b62a24d2a867bd6c47deab56e739e70bef9b662925739b9630b2dd` |
| lfc-owner-android-portable-0.1.0-dev.17.jar | `1bdf54e5a305ca299361c890630cd40d3c60798f9dc4eb166a0a29cf768e15cb` |
| lfc-owner-windows-portable-0.1.0-dev.19 | `3aac0fe7de9f7749ff8c2d7f954f87c78fad28ae4c16c4010be74c769db514d3` |
| lfc-windows-portable-0.1.0-dev.29 | `62872e2159ded88783562f4588dbee8cc81c1b8879479f86ff654dbf0ec1eb6c` |


## Verified local results

- Foundation61 exact service/runtime pins and explicit host-only
  `round2-department` selector: 257 Foundation host tests initially; new
  phase reports and final owner-local signing/status tooling expanded the
  current suite to 265 passed Python checks. General-purpose route and older
  exact selectors did not expand.
- Staff31 owning named department review, stale/cross-role/foreign and
  Android denial; primary affiliation assignment/clear and revision history
  never grant access, modify roles or change shift assignment/payroll.
  Reg26 and Owner25 independently rebuild against exact Foundation61.
- Website28 fixed the confirmed connected readiness race when an otherwise
  valid Staff TLS grant projection was generated across a second boundary.
  Receipt and final clock checks retain strict grant freshness and expiry;
  actual deterministic Staff TLS regression, stale/future/backward/expiry
  denial, protected desktop/mobile Chrome and public TLS passed.
- Windows29 named personnel/department choices including duplicate labels,
  clear sentinel, fresh exact review and owning confirm; final two builds and
  clean merged readback of native x64 EXE and portable bytes match. Actual
  C++/Java paired single-origin TLS retains ordinary Android23 scope, identity,
  attendance, finance/desk, signed badge replacement and offline sync/replay,
  operator tiles and public Website. No new ordinary Android features.
- Owner25 shared runtime and native pin-only source alignment; Master
  Windows19 and Android17 byte-identical unsigned native binaries, verified signed offer metadata and portable
  tests. Actual key-bound device add/remove, fresh bound owner operations,
  test database lifecycle, summary, wake review/recovery, and four independent
  promotion/rollback targets in disposable state. No real production push.
- Five serial actual corrected-provider supervisor regressions before final
  signing, then exact signed sequence7 connected activation and replay/CI
  denial, rollback and next activation, exclusive session/watcher, restart
  continuity and offline interrupted rollback passed. Actual redacted
  readiness phase and rollback reports passed as separate host validation.
- One-time explicit local bootstrap: actual new synthetic roots, private
  exact manifest/key/ABI gate, verified local commit, restart/reopen,
  interruption/setup/rollback/alias/collision and normal command denial;
  local reports; ordinary CI remains required for subsequent updates.
- Actual ARM313 original-signature and artifact verification followed by
  isolated x64 semantic connected/rollback/supervisor tests passed;
  original bytes immutable. The distinct manual workflow is only a proposed
  future allowlist entry. No ARM execution or compatibility claim.
- Explicit owner-local TEST release/P-256 key provisioning and persistent
  test signing continuity, with independent public pins and atomic no-replace
  output; disposable validation only. Exact local CI evidence separate
  preview/sign, manual run metadata review and normal gate checks; no actual
  owner key, CI run, publication or approval. The complete disposable
  stable-key cycle passed offline sequence 1, denied tampered signed evidence
  and failed required job without committed state changes, then separately
  reviewed/signed sequence 2 and normal watcher activation with unchanged
  database continuity, retained prior release and repeat-current no-op.
  The local read-only operator
  status shows verified journal/version and bounded wake outcomes without
  activation, live-health claims or state mutation.

## Candidate GitHub CI workflow review (not approved or executed)

A read-only GitHub workflow listing on December 23 at approximately 10:05 UTC
confirmed these manual-only workflow definitions, all with zero recorded runs
at that check:

| Purpose | Workflow ID | Repository path | Proposed exact required job |
|---|---:|---|---|
| ARM313 signed artifact semantic checks on x64 | 465242328 | `.github/workflows/manual-arm313-semantic-validation.yml` | `ARM313 signed input / x64 semantic checks only` |
| Separate x64 exact signed cohort | 465054296 | `.github/workflows/manual-cohort-validation.yml` | `Exact signed x64 cohort and connected readiness` |
| Local-equivalent developer check | 463502997 | `.github/workflows/manual-local-check.yml` | Not a manifest-specific release check |

For the Pi ARM313 candidate, the proposed manifest-specific allowlist uses
the first workflow only, with the exact independently reviewed dispatch
head SHA and required job. The second is for a different x64 candidate;
the third does not establish exact release input. This is a review proposal,
not a configured allowlist or permission to run any workflow. The exact
source SHA must be reviewed against the selected dispatch ref, successful
job output must bind the original manifest, and the owner-held TEST signer
must sign exact CI evidence. Actual Pi health, ABI, resource and physical
acceptance remain distinct. No workflow dispatch or release publication.

## Remaining owner gates

See [the Pi 2 operator runbook](ROUND2_PI2_OPERATOR_RUNBOOK.md) for the exact
reviewed local preparation and bounded connection workflow.

Actual physical Pi2 ARMv7 CPython3.13, native device/camera/printer, network and
user workflow acceptance remain open until Thor resumes testing. The host
must receive an explicitly reviewed baseline and independent test trust,
then an approved CI policy and exact signed evidence for subsequent automatic
bench-only updates. Official key custody, Windows/Android OS signing,
canonical HTTPS DNS hosting, real identity and production topology, payment
compliance and all separate production promotions require explicit owner
acceptance. No automatic production activation or GitHub Actions without
prior approval. Round 3 remains draft.

## Current documentation-only heads

The signed artifact source commits above remain immutable. Later README-only merges correct developer commands without changing runtime bytes: Staff `fc2f895c3d4f0dbd7e707b48f52dad7c36365557`, Registration `0cd02668571632b0a35d8b39efe1f521a23e3b53`, Windows `63ca2a8e8132bb15a7c8960199696ab6136ff68a`, Android `dbef606716570c2359917fda8c089fd130e36434`. Exact trees read back; no new release pins or version changes.
