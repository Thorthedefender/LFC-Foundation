# LFC-Foundation — Build and Scope Plan
Status: active working scope; final product approval retained | Baseline 0.0.0 | Transaction 000 | 2026-12-21

## Mission
Foundation is the upstream home for LFC governance, architecture, versioned contracts, reusable libraries, custom framework components and development tooling. It is not a mandatory central runtime or an authoritative store of attendee, staff or payment records. Consumers remain independently buildable, deployable and versioned; dependencies flow from consumers to Foundation, never in reverse.

## Owner directives
Owner amendment 2026-12-22: Thor approves the final product, not each individual transaction. Continue engineering, testing and reviewed merges within authorized scope; accommodate owner modifications while preserving validation and rollback evidence. Separate approval remains required for production deployment, destructive operations, financial commitments, live payments and any GitHub Actions run or knowingly triggered workflow. See [operating charter](LFC_DOT_OPERATING_CHARTER.md).
Rule 1: If LFC can own it, we own it.
Rule 1.1: If it has not been built, then we adapt an existing outside item UNTIL one can be built to serve its purpose by us.
Programming languages shall include but not be limited to Java, HTML, Python, C, C+, C++, JS, EJS, CSS, Node and others. C+ remains pending clarification. Frameworks and payment platform are LFC-owned. Final network configurations TBD as needs arise; prefer self-hosting, direct TLS and avoiding proxies where practical. Use a clean-room rebuild. Track outside dependencies, licenses, purpose, interface, replacement criteria and migration plan. Do not replace audited cryptographic primitives or required regulated infrastructure with unsafe substitutes.

## Ecosystem registry and boundaries
- LFC-Foundation: shared standards, libraries, frameworks and tooling.
- LFC-Staff-System: organizational authority, events, staff, roles and operations.
- LFC-Reg-System: attendees, tickets, orders, payments, badges and admission.
- LFC-Website: one website, two sides (attendee and staff).
- LFC-Windows: staff-only native desktop application.
- LFC-Android: native mobile application; both attendee and staff development modes approved by Thor on 2026-12-22; separate realms, client proofs and event-scoped permissions.
- LFC-Thor-Master-Control-Panel: separate owner-only control plane for server, application and database administration; Windows EXE and dedicated Android app, no browser interface. Typed least-privilege owning-provider and infrastructure administration interfaces, preview, approval, idempotent execution and audit; no arbitrary SQL/shell or cross-domain database access.
- Future: iOS/iPadOS, LFC OS/distro and other repositories TBD.
No cross-service direct database access. Domain authorities enforce permissions. Foundation supplies contracts and reusable integrations, not domain ownership. Payment orchestration and ledger remain Registration responsibilities; Foundation defines shared interfaces and test tooling. Real payment settlement requires appropriate acquiring/network arrangements and compliance. No real card data in fixtures or repositories.

## Transaction 000 — foundation decisions
| ID | Scope |
|---|---|
| 000.01 | Governance and development doctrine |
| 000.02 | Master ecosystem architecture |
| 000.03 | Repository boundaries and ownership |
| 000.04 | Languages, toolchains and coding standards |
| 000.05 | Custom framework architecture |
| 000.06 | Transitional dependency management |
| 000.07 | Database architecture and data ownership |
| 000.08 | Universal identifiers |
| 000.09 | Authentication and identity architecture |
| 000.10 | Authorization and permissions |
| 000.11 | Inter-system communication contracts |
| 000.12 | Security, encryption and threat model |
| 000.13 | Custom payment architecture and compliance boundaries |
| 000.14 | Errors, logging and diagnostics |
| 000.15 | Versioning and compatibility |
| 000.16 | Testing and validation infrastructure |
| 000.17 | Deployment architecture; network details deferred |
| 000.18 | Backup and disaster recovery |
| 000.19 | Cross-platform compatibility |
| 000.20 | Foundation decision review and implementation-readiness validation |

## Functional build roadmap
| ID | Deliverable and acceptance |
|---|---|
| 001 | Repository scaffold, reproducible builds, CI and package layout; clean checkout builds and tests. |
| 002 | Machine-readable governance and dependency inventory tooling; validate licenses and replacement records. |
| 003 | Shared identifiers, timestamps, currency and serialization; cross-language golden-vector tests. |
| 004 | Schema and API contract tooling, version negotiation and compatibility checks; breaking-change tests. |
| 005 | Core LFC framework abstractions, lifecycle, configuration and dependency boundaries; reference application tests. |
| 006 | Communication clients, request correlation, timeouts, retry and idempotency helpers; failure injection tests. |
| 007 | Identity/session protocol contracts and safe authentication integrations; expiry, revocation and replay tests. |
| 008 | Permission vocabulary and policy evaluation helpers; deny-by-default and event isolation tests. |
| 009 | Security integrations, secret handling and transport configuration; negative security tests. |
| 010 | Error model, structured logging, redaction and diagnostics; sensitive-data leakage tests. |
| 011 | Data access/migration conventions and reusable adapters; migration and rollback tests against synthetic stores. |
| 012 | Payment contracts, money helpers and synthetic payment simulator; rounding, duplicate and reconciliation tests. |
| 013 | Offline synchronization contracts, conflict handling and encrypted storage integrations; outage and recovery tests. |
| 014 | Shared web, desktop and mobile framework components as required; platform-specific accessibility and lifecycle tests. |
| 015 | Build, package, signing and release utilities; reproducibility and artifact verification tests. |
| 016 | Shared test harnesses, fixtures, contract suites and reference consumers; multi-repository integration tests. |
| 017 | Deployment, health, backup and recovery tooling; restore and rollback drills on representative self-hosted infrastructure. |
| 018 | Versioned Foundation release, consumer integration and documentation; compatibility matrix and end-to-end acceptance. |

## Development sequence
Foundation first, followed by Staff, Registration, Website, Windows and Android in dependency order. Do not require all Foundation functionality before consumer work: release minimum usable components incrementally. First ecosystem milestone: authorized administrator creates convention and opens registration, attendee registers via Website using free or simulated payment, staff verifies registration. Expand native clients after contracts stabilize. Add the owner-only Master Control Panel in dependency order with exact Foundation and owning-provider pins; isolated synthetic control workflows before any production privilege.

## Completion and release gates
Every functional transaction delivers working code, tests, documentation and rollback notes; no placeholders count as completion. Independent semantic versions, pinned dependencies, synthetic fixtures, reviewed PRs, linked consumer changes, contract compatibility, accessibility, security and secret scans, reproducible builds, backup/restore and rollback verification. Public repository must contain no credentials or real attendee/staff/incident data. No production deployment without owner approval. Toolchain, package distribution, database engines, identity implementation and exact deployment topology remain proposed/TBD. This plan does not claim implementation or production readiness.

**Release sequence amendment (2026-12-22):** finish all seven current repository builds, then [Pi 2 test bench and MSC-style automatic updater](PI2_BENCH_AND_AUTO_UPDATE.md), then separately owner-approved server deployment. See [release sequence](PI2_BENCH_AND_AUTO_UPDATE.md) for the authoritative plan; no device/deployment acceptance yet.

**Connection and operator amendment (2026-12-22):** [MSC-style direct HTTPS, 1600-second account access, owner IPv6/key-bound possession and terminal/tile controls](MSC_STYLE_CONNECTION_AND_OPERATOR_CONSOLE.md). Exact deployment and public exposure remain separately approved; prior signed artifacts remain immutable.
