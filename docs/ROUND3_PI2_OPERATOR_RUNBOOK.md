# Round 3 Pi2 physical TEST acceptance

This is the controlled fresh TEST bench path, separate from the
physically tested Round 2 sequence8 directory and separate from any
production server, live data or payment. Keep original folders, apps,
private keys and databases intact. The delivered preparation kit
contains independent reviewed development artifact recipes, the exact
Foundation host-tool commit, original known-good ARM313 offline
wheelhouse and reader/operator scripts. The kit ZIP and its input
checksums must be independently checked before executing. It is
**not** a signed release, activation or product acceptance.

## Owner decisions before physical testing

1. Approve stable owner-held TEST release signing key custody, a new
   private local test environment and actual private peer addresses.
2. Approve exact public TEST release publication and each specific
   manual GitHub Actions run. No routine pull request/merge dispatches
   Actions. Independently approve the policy and per-manifest CI
   evidence, not merely a successful job.
3. Approve exact local user-unit setup and optional headless boot
   configuration. Actual ULA IPv6 configuration and registered Master
   identity/key binding are separate decisions. No IPv4/global/link-local
   fallback for Master. Android needs two distinct stable TEST OS
   signers and compatible baseline-device acceptance; no deletion or
   clearing of existing apps.
4. Actual production hosting, DNS/HTTPS, production signatures,
   identities, payments and deployment remain separately gated.

## Sequence and boundaries

| Stage | Owning cohort | Physical acceptance |
|---|---|---|
| 1 | F65 / Staff33 / Reg29 / Website32 / Owner30 | Offline exact ARM313 source bootstrap on a new Pi folder. |
| 2 | F65 / Staff36 / Reg30 / Website33 / Owner31 | Copy-only, independently reviewed, inert Staff16→18 migration with Registration13 unchanged, exact signed approved-CI activation; retain original stores. |
| 3 | F65 / Staff36 / Reg30 / Website35 / Owner32; Windows32, Android27, Master Windows21, Master Android19 | Normal signed approved-CI compatible successor, preserving selected database generation. |
| 4 | Exact same sequence 3 artifact bytes, fresh signed release | Separately authorized local one-shot TEST fault and actual post-health rollback; consume sequence 4, keep sequence 3. |
| 5 | Exact same sequence 3 artifact bytes, fresh signed release | Separately approved normal higher sequence; verify recovery and no replay of consumed sequence 4. |

All five stages may be signed only with the one owner-held TEST key
pair on a trusted owner signing host, with exact reviewed digests,
fresh 24-hour manifest lifetime, host platform linux-armv7-cpython313
and channel bench-fixture-test. Historical native binaries are
witnesses not approved installs; latest APK inputs are unsigned and
OS signing changes their bytes. Native receipt signatures do not
authorize OS installation. Do not recover old Android disposable
signing identity by uninstalling.

One-time setup may provide source/anchor and independent public keys;
successor and fault/recovery stages must be obtained by the normal
watcher from the approved source after real separately reviewed CI,
not manually copied to Pi. The actual manual ARM313 workflow checks
exact original ARM313 signed bytes on x64 semantic simulation, not
physical ABI or live Pi acceptance.

## Local test-kit workflow

The kit's START-HERE.md and ACCEPTANCE-CHECKLIST.md give staged commands
and expected evidence, with CI-REVIEW.md spelling out publication
and manual-CI boundaries. The kit's mode-specific scripts create a
new isolated environment, verify exact independently signed inputs,
and create a separate reviewed CI/migration profile (no overwrite).
All setup scripts, source and native binaries are checked against
the provided independent package checksum. No real owner private
keys or CI approval are included.

After source bootstrap, review and stage the credential copy under
[021.14](transactions/021.14-CREDENTIAL_SCHEMA_OPERATOR_PREVIEW.md),
[021.15](transactions/021.15-CREDENTIAL_GENERATION_STAGE.md) and
[021.16](transactions/021.16-CREDENTIAL_GENERATION_ACTIVATION.md).
The normal watcher follows
[021.17](transactions/021.17-CREDENTIAL_GENERATION_SUCCESSORS.md);
CI evidence must use the documented
[independent owner review](transactions/020.71-LOCAL_TEST_CI_EVIDENCE.md).
A physical proof requires successful approved automatic delivery
without SSH/USB/manually copied artifacts after one-time setup,
durable previous known-good, real health and continuity, and
redacted diagnostic logs. The independent user-service plan is
[021.06](transactions/021.06-PERSISTENT_TEST_WATCHER_SERVICE.md).
The deliberate exact signed one-shot rollback witness is
[021.33](transactions/021.33-ONE_SHOT_TEST_ROLLBACK_REHEARSAL.md).

After sequence 3, selected synthetic account sessions and private
Website35 use [021.27](transactions/021.27-SELECTED_NATIVE_ACCOUNT_SESSION.md)
and [021.29](transactions/021.29-SELECTED_PRIVATE_ATTENDEE_WEBSITE.md).
Use local [role review](transactions/021.30-SELECTED_STAFF_ROLE_MANAGEMENT.md),
[status tiles](transactions/021.31-SELECTED_ACCOUNT_STATUS_TILES.md) and
[read-only selected DB status](transactions/021.32-SELECTED_DATABASE_STATUS.md).
Separate disposable pairing, Staff/attendee role boundaries, Master
registration and Android signing remain independently tested lanes.
See [021.09](transactions/021.09-STABLE_TEST_ANDROID_SIGNING.md) for
stable OS signing and update eligibility. All physical steps are
pending until Thor performs and reviews them; do not report local
x64 semantic results as actual Pi or device acceptance.

Later exact Master Owner34/Android20/Windows22 host-diagnostics
development adds the optional [registered diagnostics plan](transactions/021.36-REGISTERED_MASTER_DIAGNOSTICS_PLAN.md).
Existing prep kit predates this feature and remains immutable. A
separately reviewed later TEST host may export its exact scoped read-only
diagnostics config to enable the optional native resources button;
default status-only and independent early-check capabilities remain.

## Separate six-stage recovery preparation (later Dec 24 checkpoint)

The earlier physical preparation described above remains immutable.
[021.51](transactions/021.51-SIX_STAGE_RECOVERY_PREPARATION.md) records a
new standalone preparation containing the same original source/anchor
and proven offline ARM313 wheels, exact current37 for stages 3–5,
and exact target-v3 for separate account-recovery stage 6. Use the
new folder's START-HERE; do not mix old and new kit files or replace an
existing bench. The complete approved-channel recovery candidate must
be reviewed/staged onsite, not manually copied after setup. Guided
recovery.sh plan/dashboard/profile commands use the same protected
operators from 021.49/021.50. The new v2 profile is separately exported,
reviewed and configured; the original profile and source remain intact.
Stable TEST signing, real CI and publication, physical installations,
actual Master ULA, automatic update and rollback acceptance, and
production v0.0.1 are still owner gates. No Actions or production change.

## Separate initial Owner37 companion (021.60)

For the newer exact Owner37/Windows23/Android21 cohort, compose the
small [reviewed additive companion](transactions/021.60-OWNER37-ADDITIVE-PHYSICAL-COMPANION.md)
with the immutable six-stage preparation and independently pinned
development checkpoint into a **new directory**. Never overlay an
existing bench or prep. Read OWNER37-SUPPLEMENT.md before START-HERE.
Choose one route: standard 1–7 (one-shot sequence4) or alternate new-host
1/2/3/6/7/8 (one-shot sequence7). The consumed rehearsal cannot be rearmed.
Actual signing, CI, publication, actual Pi/ULA, native signing/install and
production acceptance remain separate owner gates.
