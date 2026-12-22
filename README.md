# LFC-Foundation

Upstream foundation for the Louisiana Furry Convention, LLC software ecosystem: governance, architecture, versioned shared contracts, LFC-owned framework components, build/test tooling and compatibility records. Foundation is not a mandatory live runtime, general database or payment ledger.

## Status

**Baseline 0.0.0 | Transaction 000 complete — functional development next.** Transactions 000.01–000.20 document the working engineering decisions; review the transaction records for specifics. Functional development begins with Foundation 001; no product release or deployment is complete. No LFC runtime service or library release is available yet.

- [Operating charter](docs/LFC_DOT_OPERATING_CHARTER.md)
- [Build and scope plan](docs/BUILD_SCOPE_PLAN.md)
- [Transaction decisions](docs/transactions/)
- Next: 001 — Foundation repository scaffold and local build/test entry points.

## Ecosystem

| Repository | Responsibility |
| --- | --- |
| [Foundation](https://github.com/Thorthedefender/LFC-Foundation) | Shared engineering, standards, frameworks and tooling |
| [Staff-System](https://github.com/Thorthedefender/LFC-Staff-System) | Events, personnel, permissions and operations |
| [Reg-System](https://github.com/Thorthedefender/LFC-Reg-System) | Attendee registration, orders, payments, badges and admission |
| [Website](https://github.com/Thorthedefender/LFC-Website) | Single site, public/attendee and authorized staff sides |
| [Windows](https://github.com/Thorthedefender/LFC-Windows) | Staff-only desktop application |
| [Android](https://github.com/Thorthedefender/LFC-Android) | Native mobile application; role model deferred |

## Development and validation

Current tracked source is documentation. Application build/test/run commands will be published when the independently runnable scaffold exists. Local Python, Node, C17 and C++20 tool checks passed during 000.04; not application tests. 000.07 also verified two SQLite local constraint/rollback/backup and separate-store probes; the production database engine remains undecided. Windows/Android native build and emulator/device evidence still required. Initial build tools and dependencies are recorded in [000.04](docs/transactions/000.04-LANGUAGES_TOOLCHAINS_AND_CODING_STANDARDS.md) and [000.06](docs/transactions/000.06-TRANSITIONAL_DEPENDENCY_MANAGEMENT.md). No GitHub Actions run without Thor's explicit advance approval. Use local validation.

```text
docs/
  BUILD_SCOPE_PLAN.md
  LFC_DOT_OPERATING_CHARTER.md
  transactions/
README.md
```

Use small, cohesive modules, clear interfaces and mirrored tests as functionality is added. Keep this README current with actual setup, build, test, run and status information. Never publish secrets, real attendee/staff data or payment details in this public repository. Rules 1 and 1.1 govern LFC ownership and transitional dependency replacement. Final product acceptance remains with Thor.
