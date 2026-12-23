# LFC Development Round 2 — owner priorities and Round 3 draft

Owner: Anthony Hull (Thor), December 22, 2026. This execution scope reflects Thor's new Round 2 objectives. It supersedes older next-feature sequencing, not the operating charter, Rules 1/1.1, final product authority, or safety gates. Physical hardware testing remains paused at Thor's direction; implement and validate on isolated disposable development fixtures until he resumes it. Do not run, rerun, dispatch or knowingly trigger GitHub Actions without Thor's explicit approval.

## Round 2: objectives and acceptance

| Workstream | Round 2 deliverable | Engineering acceptance (local first) |
| --- | --- | --- |
| Test bench / release | Stable single-operator Pi-compatible bench with connected ordinary staff/attendee and separate registered Master devices; GitHub-backed approved release channel and automatic safe update detection/staging. | One start/stop/status flow in SSH and onsite loopback tiles, correct trust/pairing, expiry/revocation, exact cohort check, health and failed-update rollback; no credential proof files, no stale mixed release. Read an approved signed immutable GitHub release manifest and exact architecture-matched artifacts (ARMv7/CP313 target). An optional manually dispatched Actions build may assemble the signed candidate only after owner approval; never auto-trigger workflows or install arbitrary main commits. |
| Master Windows + dedicated Android, Level 0 | Update the test bench; prepare and push an approved update to the main server; add/remove authorized devices. | Same typed operation contract and audit across both native apps. Preview exact signed release, target, before-state and compatibility; explicit approval, staging, health, rollback and receipt. Main-server control is implemented/tested against an isolated simulated destination; real promotion/deployment requires separate owner approval. Device add requires locally explicit approved device identity/key/IPv6 or appropriate ordinary device scope, no arbitrary key enrollment; removal revokes access and preserves audit. No browser Master, arbitrary shell/SQL, or real privilege changes. |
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

## Round 3 — DRAFT for Thor's review

Proposed next round after Round 2 engineering and hardware acceptance:

1. **Release and production-readiness:** hardened bench-to-main-server promotion, signed release custody, deployment health/rollback, encrypted backup/disaster recovery, monitoring and operational runbooks. Production activation is separate owner-approved work.
2. **Master Level 1:** deeper typed server/app/database monitoring and maintenance (health trends, verified backup/restore, incident diagnostics, scoped application lifecycle), never unrestricted remote shell or SQL.
3. **Staff operations:** expand HR into day-of-convention operations, department tasks, scheduling/time/attendance, registration desk, program/vendors, safety and internal communications, with real permission boundaries and usable workflows.
4. **Registration and Website:** complete attendee registration, catalog/order lifecycle, self-service recovery/cancellation, badge flows, staff management and polished responsive public/event pages; payments remain synthetic until explicit compliance/owner approval.
5. **Ordinary Android:** resume attendee/staff features only if Thor selects scope and priorities, align with current owning services rather than inventing independent authorities.
6. **Acceptance and hardening:** real device/peripheral/accessibility tests, network/security and identity configuration, signed Windows/Android release process, documented compatibility and restoration exercises; prioritize fixes from Round 2 product testing.

Round 3 remains a draft. Thor may reorder, expand or reject any item. No production rollout, live payments, real credentials or destructive operations are implied by the draft.
