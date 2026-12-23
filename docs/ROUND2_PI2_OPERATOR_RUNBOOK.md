# Round 2 Pi 2 connected test bench — owner operator runbook

**Do not deploy yet.** Thor paused physical testing. This documents the
reviewed synthetic workflow for when he explicitly resumes testing. No
production deployment, real HR or attendee records, live payments, external
publication, GitHub Actions or actual device enrollment is authorized here.

## Short SSH command option

After the exact local hardware/ABI and trust preparation below, use the
[private operator profile and short benchctl commands](transactions/020.82-PRIVATE_BENCH_OPERATOR_PROFILE.md)
instead of retyping the long flags. The example file is intentionally
unconfigured; fill reviewed local values once. Existing approval, test
scope and signed update gates are unchanged. This does not resume physical
testing or create a production service.

## 1. Choose the right baseline

Use a reviewed signed ARMv7 CPython 3.13 release cohort and the exact reviewed
Foundation host-tool source. On the Pi, first run:

```sh
python3 scripts/bench_preflight.py
```

The target must say `linux-armv7-cpython313` and the owner-reviewed offline
dependency wheel set must install with the exact hash-locked
`requirements-offline-armv7-cp313.lock`. Do not use an x64 candidate,
override ABI verification, or upgrade the interpreter indiscriminately.
An x64 semantic CI pass does not establish ARM physical acceptance.

The current sequence 8 ARM test candidate is a disposable, independently
signed local witness. Its ephemeral private key was intentionally not saved.
It can initialize a new disposable test host during its validity period,
but it **cannot be the reusable trust root for future signed CI updates**.
For a durable test bench, provision owner-held test signing keys outside the
repository and candidate folders on a trusted owner computer, independently
record the public digests, and assemble a new exact reviewed release with
those keys. Provision only on the owner's trusted Linux machine using the
[explicit local provisioning command](transactions/020.70.01-OWNER_LOCAL_TEST_SIGNER_PROVISIONING.md). Do not copy the private release signing keys to the Pi or GitHub.
See [test signing](transactions/020.70-STABLE_TEST_SIGNING.md) and
[local reviewed CI evidence](transactions/020.71-LOCAL_TEST_CI_EVIDENCE.md).
Use a separate test-only signer, never an official production key.

The [exact sequence8 handoff](ECOSYSTEM_DEVELOPMENT_RELEASE_2026-12-23-R2-ROLE.md)
adds Staff migration16. An already initialized sequence7 Staff15 test
store cannot be upgraded implicitly: the stable-key normal watcher refuses
the transition and restores the previous healthy release. The local
[copy-only migration preview](transactions/020.77-EXACT_SCHEMA_MIGRATION_PREVIEW.md)
is available under the same reusable test key, and explicit
[inert generation staging](transactions/020.78-EXACT_ISOLATED_STORE_GENERATION.md)
can prepare a new verified copy. Neither authorizes activation.
[Journal-selected TEST generation](transactions/020.80-JOURNAL_SELECTED_TEST_GENERATION.md)
uses the normal signed CI gate plus an independently reviewed local generation
evidence digest. Keep the original runtime and baseline, and retain the same
digest on every watcher restart. No changes to actual bench are authorized
while physical testing is paused.

## 2. First test bench initialization (one time only)

Start from a verified clean source checkout. On the Pi in that source
directory, create a new private parent for this **disposable** bench. Do not
delete or reuse old bench directories. A new parent name lets old evidence
remain intact.

```sh
BENCH="$HOME/lfc-bench-round2"
mkdir -m 700 "$BENCH" &&
mkdir -m 700 "$BENCH/tls" &&
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 90 \
  -keyout "$BENCH/tls/loopback.key" -out "$BENCH/tls/loopback.pem" \
  -subj "/CN=LFC synthetic loopback mirror" \
  -addext "subjectAltName=IP:127.0.0.1" \
  -addext "basicConstraints=critical,CA:TRUE" &&
chmod 600 "$BENCH/tls/loopback.key"
```

If any of the initialization commands fails, stop and keep the new parent
unchanged for inspection.

The local loopback mirror certificate is a separate disposable test TLS
identity, **not** the release-signing key or the public Website certificate.
The account connection fixture creates its own temporary trusted TLS origin.
Use independently supplied reviewed values, not hashes you derived from
an untrusted download. The candidate directory is the extracted signed
ARM313 cohort; the public key comes from independent test trust.

```sh
BASELINE=/path/to/extracted-reviewed-arm313-cohort
TRUSTED_KEY=/path/to/independently-approved-test-public-key.bin
KEY_SHA=REPLACE_WITH_REVIEWED_64_HEX_PUBLIC_KEY_SHA256
MANIFEST_SHA=REPLACE_WITH_REVIEWED_64_HEX_MANIFEST_SHA256
HOST=linux-armv7-cpython313
```

The following command uses the exact existing verifier and connected
readiness/rollback gate, without contacting GitHub:

```sh
python3 scripts/connected_bench_supervisor.py \
  --cache "$BENCH/cache" --host-root "$BENCH/host" \
  --trusted-key "$TRUSTED_KEY" --trusted-key-sha256 "$KEY_SHA" \
  --host-platform "$HOST" bootstrap-local \
  --runtime "$BENCH/runtime" --baseline "$BASELINE" \
  --cert "$BENCH/tls/loopback.pem" --key "$BENCH/tls/loopback.key" \
  --expected-manifest-sha256 "$MANIFEST_SHA"
```

Expected result: `activated` plus redacted, exact committed journal status.
Host/runtime roots must not exist before this command. If a failure leaves
a local bootstrap progress sentinel, stop; inspect redacted reports at
`$BENCH/cache/reports/`. Do not delete the marker, reset databases or rerun
against an incomplete or previously committed host. Preserve the failure
evidence for repair.

## 3. Read the existing bench status

To inspect the verified local committed/pending journal and bounded wake
history without contacting GitHub or changing state:

```sh
python3 scripts/connected_bench_supervisor.py \
  --cache "$BENCH/cache" --host-root "$BENCH/host" \
  --trusted-key "$TRUSTED_KEY" --trusted-key-sha256 "$KEY_SHA" \
  --host-platform "$HOST" status
```

The result identifies the currently committed release, any pending/blocked
update, highwater sequence, durable wake and CI-denial/recovery results.
It does not claim live service health. An unavailable or busy snapshot is
not permission to initialize, rerun or reset.

## 4. Connect the ordinary devices

Use the Pi's actual private LAN bind and explicit observed device addresses.
The addresses below are placeholders from a private IPv4 range; replace them
with the actual Pi and intended device addresses. They are not a deployment
configuration.
Use a new output path for every bounded synthetic session:

```sh
python3 scripts/connected_bench_supervisor.py \
  --cache "$BENCH/cache" --host-root "$BENCH/host" \
  --trusted-key "$TRUSTED_KEY" --trusted-key-sha256 "$KEY_SHA" \
  --host-platform "$HOST" session \
  --bind 192.168.1.10 --client 192.168.1.20 --client 192.168.1.30 \
  --output "$BENCH/session-$(date -u +%Y%m%dT%H%M%SZ)" --lifetime 900
```

Use the interactive SSH menu to create a one-use account pairing code for
the explicitly selected synthetic account and app. Enter the verified HTTPS
origin, independent trust fingerprint and code in the corresponding app.
Ordinary account-access tokens are capped at 1600 seconds; this disposable
bench session itself is bounded at 900 seconds. Never send real passwords or
credentials. Ordinary Android attendee and staff audiences remain separate;
ordinary Windows is staff only. The optional `--tiles` uses the onsite
operator browser UI on literal loopback, not a browser Master panel or
public admin site. A secured SSH tunnel may expose the local operator
page to the authenticated SSH operator, not the LAN.

The Master clients use the separate approved ULA IPv6 + P-256 device
binding and owner identity. They are **not** ordinary account-code clients.
For a Master test session use the terminal-only command with the separately
reviewed `--owner-bind-ipv6` and `--owner-inventory`; do not combine Master
with `--tiles`, accept a changed device key or open firewall/public ports.
Production-promotion targets in the current build are isolated simulations.

## 5. Automatic bench-only update (after CI and trust approval)

The normal watch command consumes only the fixed approved GitHub release
source and independently signed exact CI evidence. Publication and each
actual Actions run require Thor's separate approval. An ARM313 semantic
workflow reports exact original input and x64 test semantics only; actual
ARM resource, startup and health/rollback proof remains required.

Use an independently reviewed canonical local allowlist file and its
independently reviewed SHA-256. After owner-approved CI run(s), review actual
job output binding the exact manifest and use the separate owner-local
evidence prepare/sign command. Never substitute a fabricated local test
result, an unsigned preview, a green unrelated run or a merge to main.

```sh
CI_POLICY=/path/to/reviewed-ci-policy.json
CI_POLICY_SHA=REPLACE_WITH_REVIEWED_64_HEX_POLICY_SHA256
python3 scripts/connected_bench_supervisor.py \
  --cache "$BENCH/cache" --host-root "$BENCH/host" \
  --trusted-key "$TRUSTED_KEY" --trusted-key-sha256 "$KEY_SHA" \
  --host-platform "$HOST" watch \
  --runtime "$BENCH/runtime" --baseline "$BASELINE" \
  --cert "$BENCH/tls/loopback.pem" --key "$BENCH/tls/loopback.key" \
  --ci-policy "$CI_POLICY" --ci-policy-sha256 "$CI_POLICY_SHA"
```

Watch uses the same host identity, baseline and TLS configuration. It cannot
activate an unreviewed candidate or update during a bounded account session;
known-good health/continuity and interrupted rollback precede a new check.
No policy or signed approval evidence means no automatic activation.
For the exact department→role copied TEST store transition only, add
`--migration-evidence-sha256 REVIEWED_GENERATION_EVIDENCE_SHA256` to the
watch command, using the independently reviewed digest returned by the
inert stage. The existing journal controls selection; missing or wrong
digest after commit is a fail-closed error, not permission to recreate
the original runtime. An exact artifact-identical signed successor can reuse the selected
generation with the same evidence digest under the normal CI gate
([020.81](transactions/020.81-LINKED_TEST_GENERATION_CONTINUITY.md)).
Changed artifact sets require a reviewed route. The connected account session is a bounded disposable
fixture; it does not expose or prove the persistent diagnostic store.
There is no GitHub Actions dispatch command. A local bench-check request from
an approved Master client only schedules an earlier ordinary CI-approved
check. Actual Website, ordinary Android, Staff Windows and main-server
production promotion remains manual, separately authorized and target-specific.

## 6. If a test fails

Keep the existing bench, runtime, signed manifest and timestamped
`cache/reports/` intact. The reports identify a safe phase, component,
version, stable code and recovery result. Do not use raw logs containing
credentials, proofs or device private keys; do not commit local state.
Do not disable certificate verification, expiration, role filters, approval
or rollback checks to get a green result. If the machine needs a new local
test baseline, create a new private isolated parent rather than overwriting
an existing installation.
