# LFC-Foundation

Upstream foundation for Louisiana Furry Convention, LLC: governance, architecture, versioned contracts, LFC-owned framework components, build/test tooling and compatibility records. Foundation is an independently runnable library/tool artifact, not a required central service or domain database.

## Status

**Development 0.1.0-dev.18 | Foundation 018 — development candidate handoff and consumer pins.** The [000.20 review](docs/transactions/000.20-FOUNDATION_DECISION_REVIEW_AND_IMPLEMENTATION_READINESS.md) closes all twenty design decisions. The local scaffold provides diagnostic CLI, strict config validation, deterministic stdlib Python package and machine-readable governance/dependency inventory validation, and working shared UUIDv4, UTC timestamp, exact minor-unit Money and canonical JSON helpers in Python and Node, plus the working OpenAPI-profile validator, payload checks, breaking-change detector and exact-tested negotiation, and a working LFC application lifecycle/operation framework with local reference app, fixed-origin communication client and owning-store idempotency helper, strict access-proof validation, TLS introspection and test-only session lifecycle, and explicit fail-closed provider-local permission evaluation, allowlisted secret references and verified TLS policy, plus safe error mapping, structured diagnostics, bounded metrics and owning-store transactional audit, and separately owned local SQLite data/migration adapters and a strict test-profile-only payment simulator, and protected encrypted offline queue with provider-owned reconciliation, and portable web, staff desktop and public mobile presentation primitives, plus deterministic shared-source bundle and signed test release candidate verification, and E1/E2 synthetic reference-consumer harness, plus authenticated isolated SQLite backup/restore and signed local artifact staging/rollback, and development candidate handoff with independent exact consumer pin verification. Thor explicitly accepted Transactions 000–004; final product approval remains separate. Foundation is a signed test candidate; consumer domain applications and actual native development builds now exist. No official release, live funds, production deployment or physical target acceptance is claimed.

- [Operating charter](docs/LFC_DOT_OPERATING_CHARTER.md)
- [Build and scope plan](docs/BUILD_SCOPE_PLAN.md)
- [Transaction decisions](docs/transactions/)
- [001 Scaffold evidence](docs/transactions/001-REPOSITORY_SCAFFOLD.md)
- [002 Governance and dependency inventory evidence](docs/transactions/002-GOVERNANCE_AND_DEPENDENCY_INVENTORY.md)
- [003 Shared value contract evidence](docs/transactions/003-SHARED_VALUES_AND_SERIALIZATION.md)
- [004 Schema and API tooling evidence](docs/transactions/004-SCHEMA_AND_API_CONTRACT_TOOLING.md)
- [005 Framework core and reference app evidence](docs/transactions/005-CORE_FRAMEWORK_AND_LIFECYCLE.md)
- [006 Communication and idempotency evidence](docs/transactions/006-COMMUNICATION_CLIENTS_AND_IDEMPOTENCY.md)
- [007 Identity/session integration evidence](docs/transactions/007-IDENTITY_SESSION_INTEGRATIONS.md)
- [008 Permission vocabulary and policy evidence](docs/transactions/008-PERMISSION_VOCABULARY_AND_POLICY_EVALUATION.md)
- [009 Security integrations evidence](docs/transactions/009-SECURITY_SECRET_HANDLING_AND_TLS.md)
- [010 Errors and diagnostics evidence](docs/transactions/010-ERRORS_LOGGING_DIAGNOSTICS.md)
- [011 Data ownership/migration evidence](docs/transactions/011-DATA_ACCESS_AND_MIGRATIONS.md)
- [012 Synthetic payment evidence](docs/transactions/012-SYNTHETIC_PAYMENT_CONTRACTS.md)
- [013 Offline sync and encryption evidence](docs/transactions/013-OFFLINE_SYNC_AND_ENCRYPTED_STORAGE.md)
- [014 Presentation components evidence](docs/transactions/014-SHARED_PRESENTATION_COMPONENTS.md)
- [015 Release tooling evidence](docs/transactions/015-RELEASE_CANDIDATE_TOOLING.md)
- [016 Shared testing and reference consumer evidence](docs/transactions/016-TEST_HARNESS_AND_REFERENCE_CONSUMERS.md)
- [017 Local staging and recovery evidence](docs/transactions/017-DEPLOYMENT_HEALTH_RECOVERY.md)
- [018 Development candidate handoff evidence](docs/transactions/018-DEVELOPMENT_CANDIDATE_AND_CONSUMER_INTEGRATION.md)
- [Coordinated ecosystem development handoff](docs/ECOSYSTEM_HANDOFF.md): actual independent provider and native artifact evidence, integration, remaining owner and target gates.

## Quick start

Requirements: Git and Python 3.12+ (major 3) for the Python package; full local checks also require Node.js 24-compatible runtime and OpenSSL command for temporary TLS fixture. Python 3.12.16, Node 24.24.0 and non-bundled OpenSSL 3.5.10 locally verified. The full test environment now also requires the audited cryptography adapter and its pinned transitive Python dependencies. Use the Linux CPython 3.12 x86_64 wheel-hash lock below; other target wheels require separate compatible lock/test evidence. Full checks also require g++ with C++20 and OpenJDK with the jdk.compiler module (observed GNU 14.2.0 / OpenJDK 21.0.13.1); no native target SDK is bundled. No JS package or Docker required. From repository root on a supported Unix-like Linux x86_64 CPython 3.12 shell, provision an isolated local environment:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --only-binary=:all: --require-hashes -r requirements-offline-linux-x64.lock
```

Run the documented commands with that environment active:

```sh
PYTHONPATH=src python3 -m lfc_foundation version
PYTHONPATH=src python3 -m lfc_foundation doctor --config config/example.json
PYTHONPATH=src python3 -m lfc_foundation validate-governance --governance registry/governance.json --dependencies registry/dependencies.json
PYTHONPATH=src python3 -m lfc_foundation contract-check --contract contracts/examples/demo-v1.json
PYTHONPATH=src python3 -m lfc_foundation contract-compare --old contracts/examples/demo-v1.json --new contracts/examples/demo-v1-compatible.json
PYTHONPATH=src python3 -m lfc_foundation framework-demo --config config/example.json --label 'Synthetic example'
PYTHONPATH=src python3 -m lfc_foundation permissions
PYTHONPATH=src python3 -m lfc_foundation diagnostic-demo
python3 scripts/check.py
python3 scripts/build.py
python3 dist/lfc-foundation-0.1.0-dev.18.pyz doctor
```

PowerShell source invocation: set `$env:PYTHONPATH = "src"` then use `python -m lfc_foundation doctor --config config/example.json` with compatible Python installed. Windows execution has not yet been verified; the artifact is a Python zip application, **not** the LFC-Windows EXE.

`doctor` returns validated local configuration/runtime JSON, never connects to a network or reads credentials. Default is local; optional JSON accepts exactly schema_version (1), profile (local/test), and log_level (DEBUG/INFO/WARN/ERROR). Invalid config or command exits nonzero with safe diagnostics. Production mode deliberately unsupported.

`validate-governance` performs bounded strict JSON validation of declared rules, authority/scope, approval gates, explicit owner-review history, dependency ownership/license/provenance/replacement records and exact compatibility edges; 0 = valid, 2 = unreadable/invalid input, 3 = invalid registry. It validates declarations, not independently attesting licenses, signatures, actual compatibility or user approvals. The `registry/` files are version-controlled inputs. Selected CPython and Node runtimes are not bundled; unverified native tool/rail candidates remain unselected.

Use Python imports from `lfc_foundation.values` and Node imports from `js/lfc-values/index.mjs`. Both use `fixtures/values-v1.json` for conformance; `encode_canonical`/`encodeCanonical` outputs deterministic UTF-8 bytes, strict decoder accepts only exact canonical form (not generic inbound HTTP JSON). Money is signed bounded integer minor units, USD only in this initial contract. UTC timestamps require exactly milliseconds and Z; UUIDv4 canonical lowercase. IDs are not access credentials. Native C++/Java implementation/device proof remains deferred to appropriate consumer gates.

Contract CLI: `contract-check --contract FILE`, `contract-payload --contract FILE --operation NAME --kind request|response [--status CODE] --payload FILE`, `contract-compare --old FILE --new FILE`, `contract-negotiate --contract FILE --major N --tested-version VERSION [--require-capability CODE]`. Explicit bounded OpenAPI 3.1.1 subset and JSON Schema profile; unsupported features fail closed, not a full OpenAPI validator. Example contracts are synthetic, not deployed providers. Compatibility is conservative and shape-only, not proof of actual domain behavior or security. Exit 0 success, 2 file/input error, 3 validation/incompatibility.

The local `framework-demo` composes a dependency-ordered in-memory reference app, validates request/result and explicit synthetic authorization, creates one fixture record, reports readiness, then drains/stops. Framework component APIs support deterministic assembly, rollback and cleanup, health degradation, declared dependency access and cooperative cancellation/deadlines; serial lifecycle/dispatch rejects busy/reentrant calls. No network listener, actual identity service or production runtime. Synthetic authorizer must not be reused as production authorization.

Use `lfc_foundation.communication.ApiClient` with a trusted fixed-origin `HttpTransport` (verified TLS by default; cleartext only for explicit literal loopback tests, no bearer credentials there). Correlation, bounded deadlines, safe retries and scoped idempotency helpers are implemented. Explicit provider idempotency and same key required for retrying unknown mutations. `SqliteIdempotency` uses a caller-owned isolated database transaction after real authorization; callbacks must be DB-only and must not commit, open another transaction or call external services. SQLite is a local development choice, not a production engine selection. No live service or payment call is included.

Use `lfc_foundation.identity` for strict trusted-issuer/audience active access proof, subject binding to authority's actor/realm, staff assurance, verified HTTPS OAuth introspection adapter and local one-use PKCE state/nonce binding. SyntheticAuthority requires explicit test profile and is never an identity issuer for a real account; no HTTP credentials on loopback cleartext. Actual TLS loopback test uses an ephemeral certificate in temp storage and rejects untrusted certificate; real issuer/OIDC exchange/ID-token verification, passwords, account/device/MFA workflows, domain authorization and deployment remain later gates.

Use `lfc_foundation.permissions.ProviderPolicy` with freshly verified identity and **trusted provider-loaded** resource scope, grant and approval evidence; denies unknown/wrong realm/issuer/audience/event/org/action, expired evidence, explicit deny and missing grants. Role templates are not assignments. Explicit service delegation intersects scopes; self-owned records require owner match. Sensitive approval yields a conditional decision requiring atomic owner-service consumption, never a plain allow. Actual role administration/authorization integration in Staff/Reg/Website remains later work.

Use `lfc_foundation.security` for redacted explicit secret wrappers and trusted allowlisted env: LFC_ or relative file: references. POSIX file provider requires owner-only regular no-symlink files under caller-controlled protected root; unsupported platforms fail closed. TLS client/server policies default TLS 1.3, TLS 1.2 requires explicit rationale, mandatory hostname/certificate verification; explicit trusted CA for tested local/private integration. Server key permission checks POSIX; no production TLS or real credentials loaded. Updated loopback introspection tests cover trusted and untrusted certificate, hostname mismatch and unsafe key permissions.

Use `lfc_foundation.diagnostic` safe RFC 9457-style error mapping, allowlisted structured events, bounded in-memory or binary JSON-line sink, bounded low-cardinality metrics and separate provider-owned SQLite audit append inside an authoritative transaction. No arbitrary exception/request text or real credentials in logs; diagnostic sink failure reported, domain audit append failure requires caller rollback. This is a local helper, not a production collector or complete audit/retention service.

Use `lfc_foundation.data.LocalStore(StoreConfig(...))` with an expressly trusted owner-only absolute local/test root and Staff, Reg or Website owner. Distinct SQLite stores, owner/profile markers, foreign keys, no ATTACH/DETACH, explicit owning transaction and additive contiguous checksummed migration runner. Provider code owns actual schema and business invariants; use bound SQL parameters and domain APIs, not direct cross-store queries. Non-POSIX target/production database engine and destructive migrations remain unapproved/untested; fail closed rather than weaken controls.

Use `lfc_foundation.payments` for exact ratio rounding, largest-remainder allocation, bounded **test-profile-only** synthetic authorization/capture/void/refund/coherent journal fixtures and settlement reconciliation. No real payment adapter, card fields, merchant credentials or external network; actual payment subledger and authorized domain orchestration belong to Reg. Simulator never accepts production/local non-test profiles. Local checks only synthetic.

Use `lfc_foundation.offline` for approved lease-bound/device-scoped minimal local queue, AES-256-GCM via audited cryptography, explicit origin scope in authenticated associated data and atomic owner-only POSIX encrypted storage. Offline writes remain pending until a trusted owning provider returns verified confirmation; conflicts/revocation/expiry and outage/replay tested with synthetic provider, no unrestricted offline authorization. Native OS key stores and actual remote sync/role policy remain later gates. Use a separate secure per-lease key from approved storage, never commit keys; rotating key/lease requires reviewed pending reconciliation. Full local check requires the hash-pinned crypto/test environment; Python zipapp does not bundle third-party runtime libraries.

Shared presentation modules: `js/lfc-presentation/` renders escaped semantic public/staff navigation, `native/windows/presentation.hpp` provides portable staff-only lifecycle/layout state, and `native/android/lfc/presentation/PublicView.java` provides a portable public-only view model pending Android audience approval. Presentation availability is advisory only, never authorization. Staff scope clears when unavailable/suspended; mobile configuration retains public route but requires refreshed connectivity. Source/portable tests do not establish browser, Windows UI Automation, Android TalkBack, SDK, device or accessibility acceptance; those target gates remain open. The Python zipapp does not contain these separately consumed source components.

From a **clean Git checkout**, with the pinned Python environment active, run `python scripts/check_release.py` to build two identical test candidates (Python zipapp, shared source ZIP, canonical manifest and Ed25519 detached signature), verify exact source/version and both artifacts with an independent ephemeral public key, reject tampering and refuse overwrite. Keys remain in temporary private storage; no real signing keys, no publication. `scripts/release.py --help` describes the candidate/verify CLI; use only a specially created test key outside the checkout, raw 32-byte Ed25519 private key in an owner-only file and matching independent raw 32-byte trusted public key. Candidate directory must be new, under a trusted existing parent outside checkout; verify with exact expected commit/version and a separately trusted public key. Native signing, release authority, production key custody and owner acceptance are separate gates.

Run `python scripts/run_suite.py reference` for an isolated synthetic E1/E2 reference flow (Staff event public projection, Reg free capacity and idempotency, attendee self-read and scope-checked staff check-in). The allowlisted `unit`, `reference`, `full` and `candidate` suites emit a normalized local result with exact checkout revision, dirty flag, timing, environment and exit status; the reference flow does not execute the independent service repositories. To verify exact consumer plan baselines, clone the five repositories into sibling directories named LFC-Staff-System, LFC-Reg-System, LFC-Website, LFC-Windows and LFC-Android at the pinned revisions in `fixtures/consumer-plan-pins-v1.json`, then run `python scripts/check_consumer_plans.py --repo-root /path/to/checkouts`. This validates origin, revision, plan hash and clean checkout, **not** runtime compatibility. Real multi-repo service, TLS and native device integration remain consumer gates; reference code is test-only and rejects other profiles.

Use `lfc_foundation.recovery` for isolated **test-only** SQLite health/schema checks, authenticated AES-256-GCM snapshots bound to exact owner/version/schema/snapshot context and fresh-directory restore; encrypted snapshots are written owner-only/exclusively, original newer state stays untouched. Use an independent 32-byte per-snapshot key from trusted storage; metadata and key custody remain caller responsibility. `stage_candidate` verifies a signed test candidate and exact pins before staging a fresh protected scratch directory and running the offline diagnostic. To exercise actual local rollback and restore, clone Foundation at prior commit `2bd06d91108f097cf3420015ad7f7df56a7961e6` (dev.16) in a separate clean checkout, then from clean current checkout run `python scripts/check_recovery.py --prior-root /path/to/prior`. Uses ephemeral test keys, signed current and prior candidates, tamper rejection and isolated rollback stage, synthetic source/restore checks and measured local timings. No service promotion, production server, real DB, or real recovery objective validation.

Development handoff: `registry/consumer-compatibility.json` lists each exact-plan starting point and required shared capabilities, with real runtime integration pending. From a clean checkout, run `python scripts/check_consumer_pins.py` to build a signed test candidate, export all five exact consumer pins and verify artifacts independently using the standard-library `scripts/consume_pin.py`; it rejects mismatched artifact or evidence digests. Export a pin from a previously signed candidate with `python scripts/export_consumer_pin.py --candidate-dir /path/to/candidate --trusted-public-key /path/to/trusted-test.pub --expected-commit <exact-sha> --consumer LFC-Staff-System`. Review and save the exact pin in the consumer repository, then verify local artifact bytes before importing/executing them. No implicit upgrades, production signing/release or consumer runtime acceptance. Real consumer tests must record the exact Foundation and consumer revisions, commands, evidence and rollback compatibility.

Local check runs the mirrored Python unit/CLI suite and Node golden-vector tests and builds two byte-identical zip apps, verifies SHA-256, exercises the packaged CLI from outside checkout, tests valid configuration and invalid-production denial. `dist/` output is ignored; build command emits package and checksum sidecar. The GitHub workflow is manual dispatch only and has **not** been run; always ask Thor before Actions, use local checks. No package published.

## Layout

```text
src/lfc_foundation/      # local package: config, CLI, governance, values, contracts, framework
scripts/                 # deterministic build and local verification
tests/                   # mirrored config and CLI tests
config/example.json      # synthetic, local-only sample
registry/                # governance and dependency JSON inventories
requirements-offline-linux-x64.lock # pinned wheels for audited crypto adapter
js/lfc-values/           # Node shared value modules
js/lfc-presentation/     # web shell and navigation
native/                 # portable desktop and mobile view models
fixtures/values-v1.json # common positive/negative vectors
contracts/examples/      # synthetic API profiles and requests
docs/                    # charter, roadmap, decision and transaction evidence
.github/workflows/       # manual-only CI definition (unexecuted)
README.md
```

## Ecosystem

| Repository | Responsibility |
| --- | --- |
| [Foundation](https://github.com/Thorthedefender/LFC-Foundation) | Shared engineering, standards, frameworks and tooling |
| [Staff-System](https://github.com/Thorthedefender/LFC-Staff-System) | Events, personnel, permissions and operations |
| [Reg-System](https://github.com/Thorthedefender/LFC-Reg-System) | Attendee registration, orders, payments, badges and admission |
| [Website](https://github.com/Thorthedefender/LFC-Website) | Single site, public/attendee and authorized staff sides |
| [Windows](https://github.com/Thorthedefender/LFC-Windows) | Staff-only desktop application |
| [Android](https://github.com/Thorthedefender/LFC-Android) | Native mobile application; attendee and staff development modes approved |
| [Thor Master Control Panel](https://github.com/Thorthedefender/LFC-Thor-Master-Control-Panel) | Separate owner-only server/application/database administration; Windows EXE and Android app |

## Development governance

Use small, cohesive modules, explicit boundaries and mirrored tests, no testing credentials or real personal/payment data in this public repository. Rules 1 and 1.1 govern LFC ownership and replacement of outside dependencies. Toolchain/ownership evidence: [000.04](docs/transactions/000.04-LANGUAGES_TOOLCHAINS_AND_CODING_STANDARDS.md), [000.06](docs/transactions/000.06-TRANSITIONAL_DEPENDENCY_MANAGEMENT.md), [001](docs/transactions/001-REPOSITORY_SCAFFOLD.md). The scaffold needs only Python's standard library; build and checkout tooling are runtime/platform tools, not external app frameworks. Actual provider APIs, security, native SDK/device tests, deployment and payments remain later gates. Final product acceptance remains with Thor.

**Owner scope amendment (2026-12-22):** Android development now covers both attendee and staff. The dev.18 signed Foundation and dev.7 public-only Android artifact are unchanged; [ecosystem handoff](docs/ECOSYSTEM_HANDOFF.md) preserves the prior evidence and remaining gates.

**Seventh repository scope amendment (2026-12-22):** the [Master Control Panel plan](https://github.com/Thorthedefender/LFC-Thor-Master-Control-Panel/blob/main/docs/BUILD_SCOPE_PLAN.md) governs independent owner control-plane development. The signed Foundation dev.18 and five historical consumer pins remain unchanged pending reviewed additive owner contracts. No production privilege inferred.

**Release sequence amendment (2026-12-22):** finish all seven current repository builds, then [Pi 2 test bench and MSC-style automatic updater](docs/PI2_BENCH_AND_AUTO_UPDATE.md), then separately owner-approved server deployment. No real deployment or updater enabled yet.

**Foundation 019.01 — seventh provider and consumer scope:** development dev.19 recognizes LFC-Thor-Master-Control-Panel as an owner-control-plane repository, with explicit planned diagnostic consumer pin and corrected Android attendee/staff isolation scope. No new owner realm, role grant or privileged operation is enabled by registry membership. Existing dev.18 candidate/artifacts and historical five deployed consumer pins remain immutable; only the new control service consumes independently reviewed dev.19 initially. [019.01 evidence](docs/transactions/019.01-SEVENTH_PROVIDER.md).

**Foundation 019.02 — dedicated owner evidence, dev.20:** separate OwnerTrust/OwnerBinding/OwnerPrincipal/validator and synthetic short-lived test issuer; exclusive Windows and Android owner audiences with fresh MFA, explicit active binding and step-up freshness helper. No generic staff/attendee/service principal conversion or new provider management permissions. [019.02 evidence](docs/transactions/019.02-OWNER_PROOFS.md). Previous dev.18 and dev.19 artifacts stay independently pinned.

**Foundation 019.03 — owner summary service lanes, dev.21:** separate provider-specific service audiences, exact non-multi-audience evidence, explicit event/org grants and existing audit vocabulary for minimized Staff/Registration summaries. Native owner proof is never forwarded or converted to a service principal. No ordinary role template or management privilege. [019.03 evidence](docs/transactions/019.03-OWNER_SUMMARY_AUTHORITY.md). Prior signed candidates unchanged.

**Foundation 020.01 — coordinated signed test release and updater, dev.22:** strict seven-repository artifact/dependency/platform/lane manifest, explicit synthetic development channel separate from main, exact signed compatibility evidence, bounded fixed HTTPS pull, optional authenticated test signal reaching same locked engine, durable highwater/activation journal, verified known-good rollback and continuity manual gate, separate native artifact staging offers (no OS install). Actual disposable worker health and rollback/failure injection. [020.01 evidence](docs/transactions/020.01-ECOSYSTEM_UPDATER.md). Existing signed dev.21 and earlier dependency pins stay independent. Real bench approval, host architecture/runtime adapter and official signing not assumed. QR transitional decoder/encoder dependency ledger updated.

**Foundation 020.02 — explicit local diagnostic bench and coordinated test candidate, dev.23:** read-only target preflight, actual signed current seven-repository set, exact reviewed compatibility test harness, four real packaged service diagnostic start/health, isolated owning-store backup/restore verification and same-artifact injected rollback. See [coordinated local development release](docs/ECOSYSTEM_DEVELOPMENT_RELEASE_2026-12-22.md) and [020.02 evidence](docs/transactions/020.02-COHORT_BENCH.md). Local Linux x64 only; physical Pi 2 revision/ARM ABI, appropriate wheels, LAN setup, real device/peripheral UI and final owner/production approvals remain separate. No production or bench deployment.

**Foundation 020.03 — read-only updater and native offer inspection, dev.24:** locked, reverified committed/pending release report with an allowlisted redacted schema, explicit busy/unavailable states, and no live-health claim; fixed HTTPS native-lane metadata inspection independently verifies manifest signature, compatibility, exact identity/audience/platform, sequence floor, and installed version/digest continuity without fetching executable bytes. Test-only advisory, no installation or production signing. [020.03 evidence](docs/transactions/020.03-UPDATE_STATUS_AND_OFFERS.md). The dev.23 bootstrap and historical cohort artifact pins remain unchanged.

**Foundation 020.04 — Pi bench ABI preflight clarification:** the read-only report distinguishes kernel architecture from CPython interpreter bitness, build platform, hard-float multiarch ABI and libc. Unknown/mismatched userspace is not an install target. Existing bundle preflight remains discovery-only; no hardware assumptions or dependency installation. [020.04 evidence](docs/transactions/020.04-BENCH_ABI_PREFLIGHT.md).

**Foundation 020.05 — scoped update status and periodic pull fallback, dev.25:** dedicated read-only fixed loopback TLS endpoint, distinct proof and configured organization/event, no cache, no status-to-action route; explicit cooperative periodic test pull through the same host lock with bounded backoff and manual-recovery stop. [020.05 evidence](docs/transactions/020.05-SCOPED_STATUS_AND_PERIODIC_PULL.md). No daemon registration, real update channel, native install or production deployment. Master owner scope and native status UI remain a consumer transaction.

**Foundation 020.06 — independently signed native lane receipts, dev.26:** each newly assembled test cohort contains four compact separate Ed25519 receipts bound to the exact signed full manifest and compatibility evidence, one per native app lane. Independent Python, C++/reviewed OpenSSL test adapter and Java/JCA portable verification rejects tamper, wrong key/lane/expiry/sequence/version and same-version digest equivocation. No unsigned fallback or installation. [020.06 evidence](docs/transactions/020.06-NATIVE_LANE_RECEIPTS.md). Earlier signed manifest-only cohorts remain verifiable as historical development fixtures; native app integration and platform signer/install acceptance are separate.

**Foundation 020.07 — platform-compatible P-256 companion, dev.27:** each newly assembled test cohort also carries four canonical low-S P-256/SHA-256 signatures over the exact same receipt bytes, with a separately explicitly provisioned public point and expected host Ed25519 key fingerprint. Native Windows CNG and Android JCA support a fixed P-256 lane without external runtime crypto or unsigned fallback, while full host manifests remain Ed25519. Actual portable signature tests and repeatable Windows CNG PE compile; OS execution/installation pending. [020.07 evidence](docs/transactions/020.07-NATIVE_P256_COMPANION.md).

**Foundation 020.08 — refreshed seven-repository development candidate:** updated native staff/attendee Windows/Android dev.13 and owner dev.5, Master service dev.10, exact older domain runtime pins retained; separate dev.27 updater bootstrap and independently signed native offer receipts. [R2 exact development cohort](docs/ECOSYSTEM_DEVELOPMENT_RELEASE_2026-12-22-R2.md). Physical Pi2/target OS, official trust and final owner approval pending.

**Foundation 020.09 — explicit Android test receipt-bound APK staging, dev.28:** reusable native Java staging path rechecks independent signed P-256 metadata before a fixed-name bounded HTTPS transfer, verifies size/hash and bounded APK structure, publishes only a verified immutable test file in caller-owned private storage. Current or previously verified stage needs no artifact request, interrupted/tampered scope denied, no install or launch. [020.09 evidence](docs/transactions/020.09-ANDROID_NATIVE_STAGE.md). Consumer UI will remain metadata-only until exact new source pin and tests are complete.

**Foundation 020.10 — Pi 2 CPython 3.13 host lane, dev.29:** Thor's actual ARMv7 32-bit Raspbian 13/Python 3.13.5/glibc 2.41 compatibility test passed all four diagnostic processes with encrypted restore and restart continuity. A distinct signed `linux-armv7-cpython313` TEST host lane is now supported by the preflight, manifest and native receipt validators. No prior x64 manifest acquires ARM approval. The hash-pinned ARM wheel lock records the physically tested dependency set. [020.10 evidence](docs/transactions/020.10-PI2_CPYTHON313_LANE.md). Actual ARM updater activation/rollback and protected LAN workflows remain separate acceptance tests.

**Foundation 020.11 — native private LAN fixture boundary, dev.30:** a test-only bounded TLS bridge forwards exact organization/event/device-scoped native attendee, staff, owner and public-information routes to an independently pinned loopback provider. Explicit RFC1918 bind and client allowlist, finite lifetime, strict framing/credentials, no cookies, external proxies, redirects, public listeners or request logging. Included ARM wheel lock in the signed shared source bundle. [020.11 evidence](docs/transactions/020.11-NATIVE_PRIVATE_BENCH_BRIDGE.md). Actual LAN fixture orchestration/native endpoint setup still requires separate integration and device testing.

**Foundation 020.12 — signed user-imported native bench profile, dev.31:** exact audience-specific port set, UUIDv4 scope and device, literal private IPv4 certificate SAN, bounded fixture clock and expiry, RSA/SHA-256 test signature, independent SHA-256 CA fingerprint from the physical Pi screen. Profile files contain only public metadata/certificate and optional badge verification key, never proofs or private keys. Python signer and portable JCA verifier share strict canonical format and reject cross-audience/tampered/expired or invalid signed data. [020.12 evidence](docs/transactions/020.12-NATIVE_BENCH_PROFILE.md). UI import and Windows native verifier remain separate integration transactions.

**Foundation 020.13 — runnable shared native test fixture, dev.32:** independently verify exact signed ARM source cohort and stage the Staff20/Reg20/Website15 provider artifacts with verified historical Foundation18 in a fresh child fixture. Seed one synthetic event/store, public program/news/vendor, bounded attendee/Staff/Reg native proof realms, real synthetic checkout and badge issuance; same badge is accepted once by staff admission. Android and Windows staff endpoints bridge only through explicit private LAN bind and client IP allowlist, and export distinct signed public profiles plus separate owner-only short-lived synthetic proof files. Local loopback exercise actually ran Android dev15 portable clients end-to-end against eight fixed provider lanes; Windows scoped dashboard/session/offline enrollment, wrong proof/device and duplicate check-in denial passed. Public profile export verified separately. Actual Pi LAN and Windows native OS client still pending, owner panel integration separate. [020.13 evidence](docs/transactions/020.13-SHARED_NATIVE_TEST_FIXTURE.md). No live deployment or Actions.
