# Round 3 — v0.0.1 production readiness and staged promotion rehearsal

**HOLD: no production release or deployment approved.** The owner’s
Round 3 hopeful outcome is v0.0.1 on the production server with the
canonical .net Website and .com redirect. The independently versioned
[local engineering cohort](ECOSYSTEM_DEVELOPMENT_RELEASE_2026-12-23-R3-SELECTED.md)
is synthetic TEST only (the supported development services fail closed
for production profile). A TEST signed manifest, test fixture or
disposable native signature is never promoted as a production artifact.
Do not relabel dev artifacts to v0.0.1 to bypass these gates.

## Exact local deployment rehearsal (not installation)

Existing owning [Master Level 0 promotion simulation](https://github.com/Thorthedefender/LFC-Thor-Master-Control-Panel/blob/main/tests/promotion_simulation.py)
was re-run using exact independently signed local Website35 baseline
and Website36 successor, with both native owner client proofs and an
isolated durable target ledger:

* Baseline has four independent targets. Website/new native target
  promotion cannot proceed before compatible owning main-server
  prerequisites. Global/all-target approval is denied.
* Main-server promotion changes only those service lanes. Website,
  Windows Staff and ordinary Android remain independently selected.
* Fresh explicit preview/digest, same-client approve, separate execute,
  wrong-client denial, exact replay, stale installed-vector denial
  and concurrent approvals against the same vector passed.
* Injected Windows target failure retained its previous installed
  projection; explicit re-review succeeded; independently selected
  Android and Website transitions completed. Main-server rollback
  selected its exact known-good projection without rewriting other
  target selections. Compatibility is re-evaluated before each action.
* Every result explicitly retains `simulation_only:true` and
  `production_install_allowed:false`. No actual device, host, release
  or network change; no GitHub Actions.

## Order of owner approvals and objective acceptance

1. **Physical Pi2 TEST gates first.** Preserve the existing bench and
   prior preparation kit. Separately provision independent owner-held
   test-signing keys, actual stable ordinary/Master Android signers,
   private network/approved ULA and registered keys. Review exact signed
   approved TEST input, separately authorize each GitHub Actions run,
   and verify the physical automatic update/recovery sequence with no
   SSH/USB/manual artifact transfers after one-time setup. Confirm
   database integrity, account continuity, native sign-in, UI, both
   independent Master devices and real OS signing/upgrade eligibility.
   No incompatible application deletion or data clearing.
2. **Choose the initial production scope.** Public read-only Website
   alone or protected real account/registration functionality requires
   a deliberate owner decision. Public-only first release could reduce
   risk, but the local rehearsal does not choose the production scope.
   Real users require independently reviewed production profile,
   authentic LFC-owned account issuer/recovery, staff/attendee privacy
   and least privilege, fresh MFA, rate limits, verified TLS, audit
   redaction and data lifecycle. Payments remain disabled unless
   separately legally/compliance reviewed and expressly authorized.
3. **Review topology and isolated rehearsal:** exact production host
   architecture and OS/container runtime, approved ports, firewall and
   network boundaries, independently managed TLS certificates, secrets
   custody, encrypted backup/restore and controlled writable data
   directories. Verify free storage, process health, restart and
   rollback in separate disposable state. Do not reuse Pi fixture
   accounts, test signing roots, synthetic MFA, DB keys or test
   payment adapter. Production DB creation requires a separately
   approved owning service plan; migration of existing real data also
   requires explicit approval, verified backup and rollback/data
   reconciliation. Never grant general SQL or shell controls.
4. **Build and review an actual production-intended candidate**, separate
   signed manifest/channel and independent exact artifact compatibility,
   artifact signatures/verification, dependency/security reviews,
   agreed capacity and backup/restore, documented health checks and
   actual target test evidence. Production naming v0.0.1 is assigned
   only after these gates; native OS versions and four separate targets
   remain compatible and independently versioned. Never auto-promote
   main or any successful TEST build to the production server.
5. **Manual promotion approvals per target.** Thor independently
   reviews exact current/desired/known-good hashes, dependencies,
   affected targets, disruption/data impact, and rollback plan for
   main-server, Website, Staff Windows and ordinary Android. Do not
   treat main-server approval as authority for the others. Master
   dedicated client distribution is separate. Production activation is
   a separate approval after rehearsal; preserve exact previous working
   set and don't overwrite new real writes on rollback.
6. **Canonical Website routing and DNS/TLS approval.** The local
   [canonical edge witness](https://github.com/Thorthedefender/LFC-Website/blob/main/docs/transactions/011.28-CANONICAL_PUBLIC_EDGE_REHEARSAL.md)
   proves fixed .com → HTTPS .net for reviewed public methods/path/query,
   canonical HTTPS pass-decision, invalid host/forwarded-header/path
   denial, no fixture/admin/owner/real account work. After authorized
   topology review, issue/verify valid certificates for both names and
   renewal, configure exact DNS records and firewall scope separately,
   and test from independent off-network browsers. Confirm HTTPS .net
   loads intended reviewed content, .com returns the fixed HTTPS
   .net redirect with safe path/query, no redirect loop, unrelated hosts
   denied, internal services private, no exposed TEST account or Master
   routes. The current policy is an offline public-read rehearsal,
   not an already configured proxy or DNS/TLS issuance.

## Stop conditions and rollback

Stop if exact manifest/signature/pin/host mismatch; incompatible native
app/unknown stable signer; failed real HTTPS/health/receipt/DB continuity;
unexpected privilege, network or data exposure; unknown approval; or
production footprint differs from the reviewed plan. Record bounded
redacted timestamped diagnostics, preserve previous exact state and
reconcile with Thor. Never execute an actual production rollback,
destructive restore, certificate or DNS change without applicable
separate approval. Current development work and the above local
rehearsal impose no production or financial commitment.
