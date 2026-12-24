# Round 3 selected account development checkpoint (Dec 23 Central time)

This is an exact reviewed local engineering checkpoint, not a new physical
install kit or production release. The previously delivered Pi2 preparation
and Round 2 sequence8 are immutable. Foundation host 021.34 main
`e43742e063360dc45482af28379d110452851fca` (tree
`98002fce6f57e255da22006ff09d048b82cce517`) retains the independently
versioned F65 runtime. The exact new provider and client artifact pins are:

| Lane | Version | Artifact source commit | SHA-256 |
| --- | --- | --- | --- |
| foundation-core | 0.1.0-dev.65 | `d57bba659e6f349414e3659c346775a4575e848f` | `b3e72c21090a9852e17a48b9a8ca8f65694b5616e54a7134ebee353ef0babfe1` |
| foundation-shared | 0.1.0-dev.65 | `d57bba659e6f349414e3659c346775a4575e848f` | `af000cbf2aa62a6a3c876aabf6d8627789a939cc8aab72aee8a9061b9972be63` |
| foundation-legacy-core | 0.1.0-dev.18 | `b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8` | `3d7fed1818023b65822916550f2f2d982a778fd0f3fe56d5b3a673f453676999` |
| foundation-legacy-shared | 0.1.0-dev.18 | `b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8` | `8a494a29863d56667c82d8b5f9e93d4c8cfb8758b339cb8e64c7cf1c14a4ffe3` |
| staff-service | 0.1.0-dev.37 | `b24f32d2ed02b8134d584cc846327905ced3fa1f` | `c603aeecd4aa15263044a796564a23b0b38d6178b24e0a851d27d2f3f2f8d267` |
| registration-service | 0.1.0-dev.31 | `98fc31446c0d009ccd09214dfa4c2d4bb597bbbc` | `e66a2da3dbc8cfa0880ad54db241789b1c080fdbee873f660ab1cc1a0231d147` |
| website-service | 0.1.0-dev.36 | `7ec159eaae85d73b1d9976035c8ad19c32ecdb94` | `5733b5d6c07a25dd70172bff20006ada884666896dd608fecfe70b4f2e20defe` |
| owner-service | 0.1.0-dev.33 | `1805ec34a4118736319754fc30944af1969c3194` | `b6d93d893e49a8cff9202d175bd3cd5b03c97d8899a77592c9fd90ab521e285d` |
| staff-windows | 0.1.0-dev.32 | `fb11616a67ea15955ae5d375a6d5e6ae6b4c7301` | `a535bebf18e57a982849df52c09b5386ff60b1f0c1849cf4323bd80b939e9ca5` |
| attendee-staff-android | 0.1.0-dev.27 | `7b81c5dd499d7a9da1195a781850f71cf48f29d9` | `1f15d21ed31cf9e480336f30bb92e14ce51e551c33ac3307619221c7483005f5` |
| owner-windows | 0.1.0-dev.21 | `5393f4731520f87621e2ad841ffadc50bee8cd9a` | `2a93ace95082f3af15a4f82ae5e6b5caa3fcaa722b93e47389e953f034976db1` |
| owner-android | 0.1.0-dev.19 | `5393f4731520f87621e2ad841ffadc50bee8cd9a` | `b9ce47e7ceddffc34ce25e34297f4beebebee4c476f05877d31d2fb6205c02cd` |

The current two-convention Website fixture-only validation (011.27,
source 59a83994e67d5c82007727c8dd5f4bc10dc39276) is a test/documentation
change, not a new runtime artifact. Master native metadata transaction
015.30 pins both unchanged native clients to Owner33. Native Windows
034 and Android 009.20 exact current account provider metadata changed;
previous standalone binaries did not.

Portable artifact SHA-256:
* Windows32: a9195b00750a999d253fc752f5b5d9564c7f59ec823cef4a9d553693b49fd01f
* Android27: f2df3699d2d54fa20116b47e8621cb5e2ba4d08de85a9682d9da6c2ee6664288
* Master Windows21: 54b63126c03a6e19261de641d09f08d6a867d5f9f78d906a3d8be9859350efc0
* Master Android19: fad0e9689bf8ce3a01775e23c0570c172964bef95d5aea25f8fbea920cc5d123

## Actual local engineering evidence

Final exact twelve-artifact four-stage local signed TEST scenario
(source, credential migration anchor, existing Website35, new Website36)
verified all native receipts and P-256 companion signatures, normal
watcher successive activation/restart and owning database preservation.
Local disposable signer manifest digests (not release approvals):
`8af3b106cd8850d9a0d90c64a0ed4a259ff6b4b518b4c4afacdb802c0d5c5f8e`,
`dedd6102a3a3778b132b94a2a0a9eb658701e73f9d6b33c706e4bf72ed87bd7f`,
`a504694ed873667ab4b46ca8471d90aea5e87cb6c5e5af1ff095547a74f89f0a`,
`45b8d51a5ead50cd870d3c337b4dbae51ec0382272cc7faee5422e99038674f4`.

The exact [selected combined account host](transactions/021.34-SELECTED_COMBINED_BROWSER_ACCOUNTS.md)
passed attendee account create, login, native/browser receipt, separate
proofs and two-way password revocation; invited Staff MFA role sign-in,
role review and epoch invalidation, native/browser password rotation,
local selected operator tiles and exact read-only owning database status,
original frozen source unchanged. Foundation306 Python + 11 Node, actual
portable and runtime package proof/TLS/receipt/CLI checks passed.
Paired Windows C++/Android Java gateway with the same provider bytes
passed actual HR roles, named department, invitation/offboard, attendance,
desk/finance/offline/replay, account and simulated owner control. Master
registered C++/Java protected status and optional TEST wake with MFA,
device proof, exact durable receipt and denial passed; peer remains
simulated, not a physical ULA route. No new registered Master
management authority is implied.

Both source and packaged Website36 independently passed desktop/mobile
two-convention browser witness with one synthetic organization, distinct
conventions/venues/editions, separate event public schedule/vendor/catalog
and venue content, exact cross-event Staff denial and one attendee account
with distinct profiles/orders/receipts. Existing private combined and
public Website rendered browser regression passed.

## Remaining gates / next development

* Whole-cohort physical Pi/Windows/Android/ULA acceptance and actual
  stable owner-held independent TEST signing/CI approval. The existing
  immutable preparation kit is a prior reviewed cohort, not replaced.
* Physical no-SSH/no-USB/no-manual-file approved automatic update and
  failed-candidate rollback remains distinct from the local simulation.
* Persistent registered Master status and optional reviewed early check
  are implemented; broader typed registered Level 0/Level 1 management
  must remain separately scoped, reviewed and tested. No browser Master.
* Stable owner-held Android ordinary and Master signing identities and
  actual no-uninstall update continuity (no deletion of an incompatible
  previous app) remain gated.
* Production v0.0.1 readiness is aspirational, not approval. No real
  account issuer, real-data migration, live payment, official release,
  production deployment, public TLS or DNS/config provisioning has
  been authorized. Prepare reviewed release/deployment rehearsal and
  canonical .net / fixed .com redirect before asking for actual approval.

Zero GitHub Actions. No actual Pi, phone, Windows or production changes.

The exact new cohort also passes the
[v0.0.1 staged promotion rehearsal](ROUND3_V0_0_1_PRODUCTION_REHEARSAL.md)
with separate target selection, stale/cross-client denial, failure and
rollback. The canonical .com to HTTPS .net local policy and actual
literal-loopback HTTP response tests (Website 011.28, test-only source
1e1a5059ed780bc4cf2fc33cabe77f77b954a59a) pass without DNS/network or
production. Website36 runtime artifact identity is still immutable.

The final exact ARM313 signed-input local semantic witness
`63644bed728552264376842669ec99fff699a9b2f2376fb041187722db322df7`
verified original artifact/native-receipt/P-256 bytes and both actual
connected service and supervisor simulations, including CI-denied stage,
unreviewed-cohort rollback, replay denial, automatic next sequence,
session/watcher exclusion, interrupted rollback and restart continuity.
Local in-memory transport and x64 CPython semantic fixtures were used;
no GitHub Actions, actual armv7 execution/ABI, real CI evidence or physical
Pi acceptance is implied.
