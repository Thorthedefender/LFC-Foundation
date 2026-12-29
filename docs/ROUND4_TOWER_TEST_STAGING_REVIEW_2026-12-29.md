# Round 4 — Tower isolated TEST mock-up review packet

**Planning target confirmed by Thor on December 29, 2026, 08:33 CST:
Tower / Unraid.** Selection authorizes planning only. No host access,
installation, networking, credential creation, signing, CI, production
promotion or deployment is authorized by this decision. The existing
Pi sequence 9 and all existing Tower workloads, including MSC, remain
untouched. This packet specifies the acceptance and approval boundaries,
not an executable installation runbook.

## Proposed first milestone: a disposable representative mock-up

The successful result is an explicitly marked LFC TEST environment on
Tower, independent of the existing Pi bench and MSC installation,
using only synthetic records and owner-approved purpose-specific
TEST credentials. Preserve the seven repository ownership boundaries:
Foundation is common tooling/contracts, Staff and Registration own
their own data, Website presents those services, and Master is the
dedicated native owner lane. Windows Staff and ordinary Android are
separate client lanes; no browser Master panel. An attendee or ordinary
Staff account cannot serve as owner authorization.

| Boundary | Proposed acceptance condition |
| --- | --- |
| Host identity | Thor confirms the actual Tower host, OS/runtime and architecture; no assumed compatibility from the Pi. |
| Isolation | A separately identified TEST instance and storage with no existing MSC or Pi data, keys or service identity reused. |
| Capacity | Independently reviewed available resources and existing service continuity before any change; no hardware purchase. |
| Exposure | No public internet, DNS, router or production TLS changes; only specifically approved private clients in the reviewed topology. |
| Data | New disposable empty owning stores and synthetic fixtures only; no real attendee, staff, payment or MSC records. |
| Authority | Existing application scopes and fresh authorization preserved; no arbitrary shell/SQL access, trust shortcuts, or owner access via Website. |
| Recovery | Known-good separately reviewed state retained; stop on failed readiness, manifest identity, unexpected exposure or existing service disruption. No automatic destructive data restore. |

The actual operating environment, resource allocation, isolated storage
locations, approved private connectivity, certificate and backup choices
are not yet observed or approved. Do not invent container configuration
or port numbers. Thor's previous Tower observation showed four healthy
MSC containers after a successful deployment; this is historic evidence,
not a current host readiness attestation.

## Current exact engineering inputs — not a release

Branch heads independently read on December 29 at review; no release or
CI run is associated with this document. Foundation parent is the exact
state preceding this packet: `7a65e5c93e2f56e0bb38aea526745790fb3ab9eb`.

| Repository | Working source SHA |
| --- | --- |
| Foundation | 7a65e5c93e2f56e0bb38aea526745790fb3ab9eb |
| Staff | cfead3f8815fb4f55fb1d8ff62ee2786b2978463 |
| Registration | dc1869c6ca65cbfa0e5f5afce0659a87a5d3454e |
| Website | 03da8df9658ab2ae63862cceb9d1928cd8c70871 |
| Thor Master Control Panel | d6f6c0457795483cfa170d1708153f4f2cb4f1ed |
| Windows Staff | 903609f0bc8099f06fcaa9828a38a82b3b67afeb |
| Android | 8491bb732e5055852a58ecb2b022053f97aa013b |

Current independently reproduced unsigned service artifacts:
Staff dev39 `49923d45257ab102d89b7ab21c4ce9057bbee61334e724280e3f026502808a69`;
Reg dev34 `e091c26e4fc784fa27d5d2698ada906385c97b98cdc67a2952a3de6b90c91fa6`;
Website dev39 `3a08699d40035ad42a09ab719085e02883a531a5b4e360c4a20a138ad4530157`.
Earlier report's Website artifact is historical and superseded by the
unpublished 011.40 witness. The package comparison found twelve matched
contract digests, but active consumer artifact provenance and owning
summary version changes require separate coordinated review. These
archives are not signed, admitted or runnable on Tower by assertion.
Existing signed sequence 9 remains intact and specific to the Pi
TEST cohort. Do not repurpose its platform, keys, evidence or sequence.

### Blockers tracked before a deployable candidate

- Actual Tower architecture, runtime, available resource capacity and
  isolation boundaries not confirmed. Record only nonsecret facts from
  a separately approved owner observation.
- Complete exact compatible seven-repository artifact cohort must be
  reviewed and rebuilt for the actual supported target. Do not alter
  existing admission controls to accommodate a different platform.
- Native Windows and Android builds require the reviewed SDK/toolchain
  and exact input packages; portable C++/Java fixture checks establish
  behavior, not installable signed binaries.
- Separate candidate identity, TEST signing, independently reviewed CI
  (if approved), and deployment approval remain outstanding.
- Owner credential enrollment/device registration and real native
  acceptance must be witnessed by Thor himself. No passwords, MFA
  seeds, recovery codes, or private keys in chat or source control.

## Ordered checkpoints and approvals

| Gate | Work / acceptance | Current state |
| --- | --- | --- |
| A — Planning target | Select Tower, separate from Pi and MSC. | Confirmed 08:33 CST |
| B — Staging boundary review | Thor reviews proposed isolation and supplies or authorizes nonsecret readiness observations. | Awaiting owner review; no host action |
| C — Candidate review | Exact target-compatible source/artifact cohort, independent tests, known-good recovery plan and native toolchain prerequisites. | Local evidence partial |
| D — TEST staging consent | Review actual host identity, isolated footprint, intended service impact, resource allocation, exposure and recovery plan. Separate approval of exact proposed changes. | Held |
| E — Staged instance evidence | Independently distinguish actual running artifact identity, readiness and selected store, verify no impact to MSC/Pi. Synthetic convention and data-lifecycle checks. | Not performed |
| F — Owner enrollment | Thor personally enrolls TEST owner credentials/MFA and authorized devices using existing approved product flow; observe native sign-in, expiry/revocation and recovery without sharing secrets. | Held |
| G — Native acceptance | Independently witnessed Windows Master then dedicated Android, ordinary native lanes and review of permitted Level 0/1 capabilities. Level 2 remains independently reviewed on-network only; no L3–5 or off-network Master in R4. | Pending |
| H — Round 4 acceptance | Complete remaining 19-objective matrix, including recorded deferred physical tests, two-convention isolation, restart/live-health, peripherals and separate v0.0.1 readiness. | Pending |

Gate B approval would only accept the design direction and allow
collection/review of a minimal nonsecret readiness record. It is not
approval of Gate D or F, signing, release publication, CI, network change
or production. A failed or unavailable observation holds the affected
gate; independent routine safe development continues. End-to-end
success must be witnessed on the actual approved target; distinguish
reported process state and stale samples from independently observed
live health. The separate production decision remains held.

References: [approved scope](DEVELOPMENT_ROUND_4_OBJECTIVES_2026-12-28.md),
[deployment architecture](transactions/000.17-DEPLOYMENT_ARCHITECTURE.md),
[historical package comparison](ROUND4_PACKAGE_COMPATIBILITY_CHECKPOINT_2026-12-29.md),
[Round 3 staged promotion rehearsal](ROUND3_V0_0_1_PRODUCTION_REHEARSAL.md).
