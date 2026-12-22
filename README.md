# LFC-Foundation

Upstream foundation for Louisiana Furry Convention, LLC: governance, architecture, versioned contracts, LFC-owned framework components, build/test tooling and compatibility records. Foundation is an independently runnable library/tool artifact, not a required central service or domain database.

## Status

**Development 0.1.0-dev.3 | Foundation 003 — shared value contracts (Python and Node).** The [000.20 review](docs/transactions/000.20-FOUNDATION_DECISION_REVIEW_AND_IMPLEMENTATION_READINESS.md) closes all twenty design decisions. The local scaffold provides diagnostic CLI, strict config validation, deterministic stdlib Python package and machine-readable governance/dependency inventory validation, and working shared UUIDv4, UTC timestamp, exact minor-unit Money and canonical JSON helpers in Python and Node. Thor explicitly accepted Transaction 000 and 001; final product approval remains separate. No production service, public release, domain application, live payments or native builds are complete.

- [Operating charter](docs/LFC_DOT_OPERATING_CHARTER.md)
- [Build and scope plan](docs/BUILD_SCOPE_PLAN.md)
- [Transaction decisions](docs/transactions/)
- [001 Scaffold evidence](docs/transactions/001-REPOSITORY_SCAFFOLD.md)
- [002 Governance and dependency inventory evidence](docs/transactions/002-GOVERNANCE_AND_DEPENDENCY_INVENTORY.md)
- [003 Shared value contract evidence](docs/transactions/003-SHARED_VALUES_AND_SERIALIZATION.md)
- Next: 004 — Schema and API contract tooling, version negotiation and compatibility.

## Quick start

Requirements: Git and Python 3.12+ (major 3) for the Python package; full local checks also require Node.js 24-compatible runtime. Python 3.12.16 and Node 24.24.0 locally verified. No third-party Python or JS dependency or Docker required. From repository root on a Unix-like shell:

```sh
PYTHONPATH=src python3 -m lfc_foundation version
PYTHONPATH=src python3 -m lfc_foundation doctor --config config/example.json
PYTHONPATH=src python3 -m lfc_foundation validate-governance --governance registry/governance.json --dependencies registry/dependencies.json
python3 scripts/check.py
python3 scripts/build.py
python3 dist/lfc-foundation-0.1.0-dev.3.pyz doctor
```

PowerShell source invocation: set `$env:PYTHONPATH = "src"` then use `python -m lfc_foundation doctor --config config/example.json` with compatible Python installed. Windows execution has not yet been verified; the artifact is a Python zip application, **not** the LFC-Windows EXE.

`doctor` returns validated local configuration/runtime JSON, never connects to a network or reads credentials. Default is local; optional JSON accepts exactly schema_version (1), profile (local/test), and log_level (DEBUG/INFO/WARN/ERROR). Invalid config or command exits nonzero with safe diagnostics. Production mode deliberately unsupported.

`validate-governance` performs bounded strict JSON validation of declared rules, authority/scope, approval gates, explicit owner-review history, dependency ownership/license/provenance/replacement records and exact compatibility edges; 0 = valid, 2 = unreadable/invalid input, 3 = invalid registry. It validates declarations, not independently attesting licenses, signatures, actual compatibility or user approvals. The `registry/` files are version-controlled inputs. Selected CPython runtime is not bundled; other unverified tool/rail candidates remain unselected.

Use Python imports from `lfc_foundation.values` and Node imports from `js/lfc-values/index.mjs`. Both use `fixtures/values-v1.json` for conformance; `encode_canonical`/`encodeCanonical` outputs deterministic UTF-8 bytes, strict decoder accepts only exact canonical form (not generic inbound HTTP JSON). Money is signed bounded integer minor units, USD only in this initial contract. UTC timestamps require exactly milliseconds and Z; UUIDv4 canonical lowercase. IDs are not access credentials. Native C++/Java implementation/device proof remains deferred to appropriate consumer gates.

Local check runs the mirrored Python unit/CLI suite and Node golden-vector tests and builds two byte-identical zip apps, verifies SHA-256, exercises the packaged CLI from outside checkout, tests valid configuration and invalid-production denial. `dist/` output is ignored; build command emits package and checksum sidecar. The GitHub workflow is manual dispatch only and has **not** been run; always ask Thor before Actions, use local checks. No package published.

## Layout

```text
src/lfc_foundation/      # local package: config, version, diagnostics, CLI, governance modules
scripts/                 # deterministic build and local verification
tests/                   # mirrored config and CLI tests
config/example.json      # synthetic, local-only sample
registry/                # governance and dependency JSON inventories
js/lfc-values/           # Node shared value modules
fixtures/values-v1.json # common positive/negative vectors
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
| [Android](https://github.com/Thorthedefender/LFC-Android) | Native mobile application; role model deferred |

## Development governance

Use small, cohesive modules, explicit boundaries and mirrored tests, no testing credentials or real personal/payment data in this public repository. Rules 1 and 1.1 govern LFC ownership and replacement of outside dependencies. Toolchain/ownership evidence: [000.04](docs/transactions/000.04-LANGUAGES_TOOLCHAINS_AND_CODING_STANDARDS.md), [000.06](docs/transactions/000.06-TRANSITIONAL_DEPENDENCY_MANAGEMENT.md), [001](docs/transactions/001-REPOSITORY_SCAFFOLD.md). The scaffold needs only Python's standard library; build and checkout tooling are runtime/platform tools, not external app frameworks. Actual provider APIs, security, native SDK/device tests, deployment and payments remain later gates. Final product acceptance remains with Thor.
