# Foundation Transaction 001 — Repository scaffold, reproducible local build and test entry points

**Status: implementation complete for local scaffold; no production/product release.** Base [000.20](000.20-FOUNDATION_DECISION_REVIEW_AND_IMPLEMENTATION_READINESS.md), merge `75a14f79b0ccef7b112e97daad42d0bf851e4740`. Development version `0.1.0-dev.1`. Scope: independent, standard-library-only Python local tool scaffold; no central runtime, externally hosted application, schema, identity, payment or native features.

## Actual functionality

- Modular Python source with strict local/test-only JSON configuration, documented safe error, size/duplicate/type checks, runtime readiness and version CLI; explicit refusal of production profile, no network connection.
- Reproducible Python zip application: deterministic sorted source files, fixed ZIP metadata, SHA-256 sidecar, out-of-tree invocation. No package install/network required beyond source retrieval, no external app framework.
- Local test entry point runs unittest suite plus deterministic build, digest and isolated packaged entry-point tests. Test fixture sample local only. Manual-only GitHub workflow runs these same commands if Thor authorizes dispatch. No Actions run during transaction; remote runner execution unverified and separately gated.
- README includes actual source/package commands, status, layout, platform limitations and next work. Tests mirror config and CLI modules; build and validation scripts separate, no blob code.

## Local verification (2026-12-22 UTC)

Cloned exact Foundation main base into isolated Linux x86_64 scratch, Python 3.12.16. Executed `python3 scripts/check.py` (exit 0): **12 unit/CLI tests passed**, covering valid/default/nonempty config, malformed/duplicate/non-finite/oversized JSON/invalid UTF-8, invalid fields/types/profiles, missing file, safe error redaction, version/doctor and unknown command. Built two byte-identical zip apps; verified SHA-256 `3b8e586d36cf9d4d2799de2c6784c0659ad30c0dcc3e6a7d9f450ea7f1a29918`, ran packaged doctor/version from outside checkout without source PYTHONPATH and checked valid test config plus production profile denial. No real data, external Python deps, provider network, payment processing or workflow execution. Local validation only, not native/production/application functionality.

## Acceptance and rollback

Working local independent tool entry point, package generation, configuration/readiness smoke, mirrored positive/negative tests, reproducible output and README verified. CI definition triggers workflow_dispatch only; execution requires Thor's separate consent and not tested remotely. No external install, public package release or deployed product. Rollback by reviewed revert of scaffold files; no data or environment migration. Confirm actual merge/PR and local test evidence before marking. Next **002 — Machine-readable governance and dependency inventory tooling**. Foundation's functional framework/contract/value features follow later transactions.


**Owner review recorded:** Thor explicitly confirmed Transaction 001 green on 2026-12-22T06:47:21Z. Recorded in 002 governance registry; no production or final product approval implied.
