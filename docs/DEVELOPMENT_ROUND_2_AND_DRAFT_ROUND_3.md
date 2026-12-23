# LFC Development Round 2 — owner priorities and historical Round 3 draft

**Superseded for Round 3:** [Owner-approved Round 3 execution scope and actual Round 2 test closure](DEVELOPMENT_ROUND_3_OBJECTIVES.md), approved 23 December 2026. The original Round 2 objectives, earlier pause instructions and draft below are retained as historical decisions, not current authorization or execution scope.

Owner: Anthony Hull (Thor), December 22, 2026. This execution scope reflects Thor's new Round 2 objectives. It supersedes older next-feature sequencing, not the operating charter, Rules 1/1.1, final product authority, or safety gates. Physical hardware testing remains paused at Thor's direction; implement and validate on isolated disposable development fixtures until he resumes it. Do not run, rerun, dispatch or knowingly trigger GitHub Actions without Thor's explicit approval.

## Round 2: objectives and acceptance

| Workstream | Round 2 deliverable | Engineering acceptance (local first) |
| --- | --- | --- |
| Test bench / release | Stable single-operator Pi-compatible bench with connected ordinary staff/attendee and separate registered Master devices; GitHub-backed approved CI release channel and automatic verified bench-only activation, health checks, rollback and error reports. | One start/stop/status flow in SSH and onsite loopback tiles, correct trust/pairing, expiry/revocation, exact cohort check, health and failed-update rollback; no credential proof files, no stale mixed release. Read an approved signed immutable GitHub release manifest and exact architecture-matched artifacts (ARMv7/CP313 target). Require signed provenance for the allowlisted CI workflow/check list, exact source/artifact identities and successful reviewed checks before automatic bench activation; ask Thor before launching or knowingly triggering any Actions run. Never install arbitrary main commits. |
| Master Windows + dedicated Android, Level 0 | Manage bench update status/recovery; Thor manually selects and pushes approved updates to Website, ordinary Android, Staff Windows, or main server separately; add/remove authorized devices. | Same typed operation contract and audit across both native apps. Preview exact signed release, target, before-state and compatibility; explicit approval, staging, health, rollback and receipt. Implement each production target against an isolated simulated destination, with independent compatibility checks, exact release selection, health, receipt and rollback; no batch/global promotion or automatic production activation. Real promotion/deployment requires separate owner approval. Device add requires locally explicit approved device identity/key/IPv6 or appropriate ordinary device scope, no arbitrary key enrollment; removal revokes access and preserves audit. No browser Master, arbitrary shell/SQL, or real privilege changes. |
| Staff Windows — HR | Staff personnel/HR operations backed by owning Staff-System (staff roster, onboarding/invitations, scoped roles/departments, staffing/shift assignment, pending volunteer/request review, attendance/status and offboarding). | Manager-scoped HR workspace and named records, current eligible choices, reviewed changes, stale/duplicate/cross-role denial, owning Staff audit, no raw IDs as the default workflow. Sensitive personal record details absent unless required and authorized; no payroll, compensation, medical or legal HR expansion without explicit scope. |
| Ordinary Android | No new feature objectives at present. | Preserve verified builds and current connected account compatibility; only necessary regression repairs or cohort rebuilds. This does not pause the dedicated Master Android app. |
| Website | Viewable site hosted on the test bench. | Actual rendered public event pages from current owning data at an explicit private-LAN HTTPS origin with desktop/mobile layout, health and content publication; correct cache/security behavior, no exposed fixture controls or owner routes. Protected browser roles remain distinct; do not invent live account signup or public production hosting. |
| Test database lifecycle | Create, migrate, update, reset and delete registered disposable test databases through typed Level 0 controls, with owning-provider integrity and lifecycle evidence. | Exact test-only path/target guard, schema version and checksum, previewed create/update/migrations with rollback; protected fresh backup and validation before reset/delete, exact target confirmation, audited receipt and verified restore/recreate. Tests use new isolated disposable data. Actual destructive actions on existing bench data or any real/production data require separate owner approval. No raw SQL, arbitrary path or cross-owning database mutation. |
| Planning | Prepare a draft of Round 3. | Clearly label as proposed, not owner-approved execution scope. |

### Sequence

1. Finish the current common-runtime Master native alignment, shared synthetic owner/ordinary gateway, exact cohort build evidence and reproducible unified bench startup.
2. Implement approved GitHub release discovery, integrity/staged rollback and Level 0 Master update/device controls; unify the bench operator view while keeping Master identity separate.
3. Make the Website viewable on the test bench through the explicit private HTTPS surface. Implement test-only database lifecycle and safe previews.
4. Expand Staff-System and ordinary Windows HR workspace against actual scoped owning state, including pending shift/volunteer review and roster/department management.
5. Rebuild and validate the whole coordinated development cohort, including unchanged ordinary Android compatibility, with exact evidence. When Thor resumes testing, perform physical Pi2/Windows/Android/browser acceptance and resolve blockers before any separately approved server rollout.

### Release and diagnostics clarification (Thor, 22 December)

- The test bench alone automatically consumes signed, compatible artifacts produced by the approved CI workflow/check list. Verify provenance, successful required checks, manifest signature and exact artifact digest before activation; retain prior known-good state. Existing owner approval for every Actions run/rerun/dispatch or knowingly triggered workflow is unchanged. Until the list, trusted signing key, and eligible release exist, remain stage-only/fail closed.
- Master Level 0 presents independent Website, ordinary Android, Staff Windows and main-server targets with current and eligible versions, exact target selection, preview and separate owner-confirmed manual push. A bench success does not authorize any production push. Dedicated Master native releases remain their own signed lane. Test target adapters with disposable state; never bypass OS update approval or overwrite live database writes.
- Emit bounded, structured UTC-timestamped bench update, failure, rollback and health reports: release/version, component, stable error code, outcome and correlation ID. Keep local reports first; optional sanitized repository export to `docs/error-logs/` on a report-only branch, with no tokens, keys, credentials, raw requests, private data or arbitrary stack contents; verified no Actions triggers and separately configured owner-approved write credentials. Export failure cannot stop recovery. No live export enabled initially.
- Future public canonical host: `https://louisianafurryconvention.net`; `https://louisianafurryconvention.com` redirects to the canonical host using a fixed HTTPS destination with safe path/query handling; valid certificates on both. Thor confirmed renewed ownership; DNS and TLS configuration are deferred to explicit production deployment approval. The private test bench remains isolated on its literal private IP.

## Round 3 — DRAFT for Thor's review

Proposed next round after Round 2 engineering and hardware acceptance:

1. **Release and production-readiness:** hardened bench-to-main-server promotion, signed release custody, deployment health/rollback, encrypted backup/disaster recovery, monitoring and operational runbooks. Production activation is separate owner-approved work.
2. **Master Level 1:** deeper typed server/app/database monitoring and maintenance (health trends, verified backup/restore, incident diagnostics, scoped application lifecycle), never unrestricted remote shell or SQL.
3. **Staff operations:** expand HR into day-of-convention operations, department tasks, scheduling/time/attendance, registration desk, program/vendors, safety and internal communications, with real permission boundaries and usable workflows.
4. **Registration and Website:** complete attendee registration, catalog/order lifecycle, self-service recovery/cancellation, badge flows, staff management and polished responsive public/event pages; payments remain synthetic until explicit compliance/owner approval.
5. **Ordinary Android:** resume attendee/staff features only if Thor selects scope and priorities, align with current owning services rather than inventing independent authorities.
6. **Acceptance and hardening:** real device/peripheral/accessibility tests, network/security and identity configuration, signed Windows/Android release process, documented compatibility and restoration exercises; prioritize fixes from Round 2 product testing.

Round 3 remains a draft. Thor may reorder, expand or reject any item. No production rollout, live payments, real credentials or destructive operations are implied by the draft.

## December 23 engineering handoff — current Round 2 scope

See the [exact sequence 7 local development handoff](ECOSYSTEM_DEVELOPMENT_RELEASE_2026-12-23-R2-DEPARTMENT.md) and [Pi 2 operator runbook](ROUND2_PI2_OPERATOR_RUNBOOK.md). Round 2 local engineering scope has working synthetic implementations and coordinated signed development evidence; product/physical/production acceptance is explicitly separate.

| Workstream | Verified local engineering | Remaining acceptance / owner gate |
|---|---|---|
| Test bench / release | Explicit signed offline first baseline, protected host/runtime, actual connected account and diagnostic readiness, stable TEST key sequence, CI signature and required-job denial, exact rollback/continuity, read-only status/wake history and timestamped redacted error reports. | Actual Pi 2 ARM313 runtime and private LAN/device acceptance, owner-local reusable test signing custody, approved exact CI policy/run and publication. No Actions without prior explicit approval. |
| Master native Level 0 | Both native builds and actual portable TLS bound owner/device update requests, database/server/app status, registered owner-device enrollment/revocation, independent typed simulated Website/ordinary Android/Staff Windows/main-server promotions and rollback. | Physical Windows/Android/IPv6/key storage, owner review of real target inventory and separate manual authorization for every production destination. Ordinary account authority remains separate. |
| Staff Windows HR | Named roster, invitations with second reviewer, offboard, scoped role and shift staffing review, attendance workflow, reviewed primary department assign/clear, actual C++/Staff TLS and stale/foreign denial. | Native device/UI/peripheral and owner HR workflow acceptance; no real personnel records or payroll scope. |
| Ordinary Android | Dev23 replacement-clock regression only; protected existing attendee/staff compatibility and paired TLS checked. | Physical native and OS signature continuity; no feature expansion in Round 2. |
| Website | Website28 actual current public and protected desktop/mobile Chrome and TLS, corrected strict editorial grant receipt/final-time readiness race. | Test-bench hardware/LAN presentation; canonical production DNS/TLS only with separate approval. |
| Test DB lifecycle | Typed create/migrate/update/reset/delete, guarded disposable state, backup/isolated restore and continuity using both Master client contracts. | Existing bench/real data destructive operations require explicit separate owner approval. |
| Round 3 | Draft above is ready for Thor's review. | No Round 3 scope is treated as accepted merely by completing the Round 2 local implementation. |

## Later December 23 Round 2 role checkpoint

[Exact sequence8 development evidence](ECOSYSTEM_DEVELOPMENT_RELEASE_2026-12-23-R2-ROLE.md)
supersedes the artifact matrix above without changing the original owner
objectives or approving Round 3. Staff32/Windows30 adds a named restricted
HR role-change preview/request/review/second-actor approval/commit workflow
for the existing ordinary accepted invitation templates only. No new
ordinary Android feature, browser or Registration role authority; Master
native artifacts reproduce unchanged.

The coordinated sequence8 local x64 connected and supervisor evidence and
ARM313 signed semantic simulation pass. An existing Staff15 store never
migrates implicitly: independent preview and stage verify owning Staff15→16
on an isolated copy. The reviewed exact generation now activates through
normal signed CI and the existing release journal, preserves original
data/key/backups, and recovers a killed watcher or failed candidate without
data fallback. Committed writes and backups survive restart; identical
signed artifact successors continue using authenticated immutable release
links, whereas changed artifact sets fail closed. Remaining owner gates:
physical Pi/device/browser acceptance, real CI allowlist/runs, stable TEST
signer custody and explicit production approvals. Round 3 remains draft.
