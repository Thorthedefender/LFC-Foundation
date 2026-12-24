# Round 3 Owner37 continuation — read before starting a new disposable TEST

This is a separately composed initial preparation, not an upgrade to an
already running bench. Only use the new directory made by the companion.
The earlier six-stage ZIP, existing bench, Round 2, apps and keys remain
untouched. No signed release, installed application, real CI evidence,
private signing key or production setup is included.

## Choose ONE rollback track before initial setup

Use the original START-HERE steps A and B. Sign and review source (1),
anchor (2), then automatic successor (3) with the same owner-held TEST
trust, exact new host source and reviewed CI policy. No SSH, USB or manual
artifact transfer after initial setup. Observe automatic update with no
forced check.

| Track | Exact stages | One-shot rollback |
|---|---|---|
| Standard (recommended if following the earlier guide) | 1, 2, 3, 4, 5, 6, 7 | Stage 4 fails after healthy start, stage 5 recovers; stage 7 normally activates. |
| Owner37 rollback focus (separate fresh host only) | 1, 2, 3, 6, 7, 8 | **Skip 4 and 5 completely**; stage 6 follows committed 3. Stage 7 fails after healthy start, stage 8 recovers. |

The local one-shot plan cannot be rearmed on the same host. Do not clear
it, reset highwater or remove any state. Never attempt stage 8 after a
successful stage 7; the reviewed successor is exactly one direct
continuation of the original v3. If any unexpected state occurs, stop
and preserve it. Neither route is a physical pass until Thor observes
the actual Pi and application results.

For Standard, follow START-HERE C, D and E including the one-shot at
stage 4, higher stage 5 and independent copy-only stage 6 review.
For Owner37 rollback focus, follow C only through the observed automatic
stage 3; skip the Controlled rollback subsection (4/5), do D, then E
from committed stage 3 with higher sequence 6. The one-shot remains
unused. Both routes exercise an autonomous verified successor and a
post-health rollback without forced activation or artifact transfer.

## After the independently reviewed recovery profile commits sequence 6

Verify the exact current and retained database generation on the local
dashboard and test accounts. Close all bounded sessions.

On the **trusted signing host** (not the Pi), with the same independently
approved stable TEST signer as stages 1–6:

```sh
bash sign-candidate.sh owner-reports "$HOME/lfc-round3-signers/test" "$HOME/lfc-r3-owner-reports"
```

Record the independent sequence 7 manifest digest. Do not copy the
candidate to the Pi. Review the exact signed inputs and all native receipt
lanes with `check_signed_input.py owner-reports`. Follow CI-REVIEW.md:
separate real publication approval, explicit approval for each manual
Actions workflow, exact reviewed CI result/evidence signing and separate
publication approval. No fabricated metadata, global activation approval,
real production signing or old CI trust pin reuse.

**Standard track:** no new fault plan; after separately authorized
publication, normal watcher fetches, verifies, health checks and
activates stage 7. Do not trigger a manual update, use SSH/USB or copy
files after setup.

**Owner37 rollback focus:** before approved sequence 7 publication,
with no active session and the independently reviewed actual committed
sequence 6 hash and candidate sequence 7 hash, arm the one-shot in the
Pi's onsite terminal. This does not authorize or trigger activation:

```sh
bash bench.sh --recovery arm-rollback-rehearsal \
  --expected-current-manifest-sha256 REVIEWED_SEQUENCE6_MANIFEST_SHA256 \
  --expected-candidate-manifest-sha256 REVIEWED_SEQUENCE7_MANIFEST_SHA256 \
  --confirm-test-rollback-rehearsal
bash bench.sh --recovery rollback-rehearsal-status
```

After separately approved publication and real exact CI evidence, observe
normal watcher starting the candidate, verified health and consumed
failure, rollback to exact sequence 6 with highwater 7, and replay denial.
Then only sign a separate new higher candidate with the **same exact
Owner37 artifacts** and same TEST keys:

```sh
bash sign-candidate.sh owner-reports-retry "$HOME/lfc-round3-signers/test" "$HOME/lfc-r3-owner-reports-retry"
```

Repeat exact review/publication/CI gates for 8. Observe autonomous
activation and restart, with original v3 anchor/data and frozen v2
unchanged. No second rehearsal plan. A rejected CI run is not a rollback.

## Optional read-only successor preview

If an independently reviewed onsite maintenance window intentionally
keeps the watcher stopped **before** publication, use the separate
schema-2 recovery profile and approved channel to preview the exact
candidate with all receipts. The new local prompts are:

```sh
bash owner-successor.sh preview
```

Supply the actual current committed sequence 6 manifest digest,
independently reviewed candidate manifest digest and independently
recorded P-256 public key/path/digest. The preview may cache verified
bytes but never changes the journal or owning stores, selects a release,
or grants activation authority. Resume the exact reviewed watcher only
through its separate local service approval; do not count a manually
resumed watcher as the strict after-setup no-command update observation.
The default signed/CI/health updater already restricts the successor to
the exact independently reviewed artifact cohort.

## Observe and record

```sh
bash bench.sh --recovery status
bash bench.sh --recovery generation-status
bash bench.sh --recovery dashboard
bash bench.sh --recovery session --selected --private-browser
```

For an intended physical automated update observation, use the already
running local dashboard or registered Master, not an SSH command or
forced check. The dashboard now distinguishes current software sequence
7 or 8 from the retained database generation anchor (sequence 6).
The current/anchor manifest digests are under expandable **Exact
reviewed manifest identities**. No live health or database mutation
claim is inferred. Test ordinary Staff and attendee recovery against
existing synthetic accounts, retained role/MFA, receipt/profile/badge,
and old-session/replay/cross-client denial. Stop the bounded session
cleanly. Preserve all source data and logs.

Owner37 / Master Windows23 / Master Android21 are new exact development
inputs; ordinary Staff Windows33 and Android29 remain unchanged.
Do not install an unsigned APK or delete any existing application.
Compatible owner-approved stable signing and actual device/ULA
registration remain separate. Native receipts do not confer OS signing.

Optional Master update report witness: after separately approved actual
ULA and registered device/key identity, fresh owner MFA and the existing
private status relay, independently review a **different** loopback TLS
reports configuration, CA/key/proof and exact host/profile pins.
See 021.54/021.57 in docs/transactions and the Master 015.36–015.38
transaction documents. The optional `owner-registered-reports-plan`
exports only a separate private capability config, with no install or
activation. Use the same exact signed Owner37 cache artifact, not an
executable inside the host data root. No arbitrary shell, SQL or browser
Master. Both enabled registered native apps should display actual
`UPDATE_ROLLBACK_VERIFIED` (sequence 4 or 7 according to track)
and `UPDATE_ACTIVATED` (sequence 7 or 8), with default scope denied.
If recent bounded history no longer includes the relevant failure,
record the actual observed reports and only claim what is visible.
Never add or manufacture reports.

## Stop conditions

No owner-held keys, real CI approval/evidence, public release, ULA,
stable signer or physical result is supplied by this kit. Production,
DNS/TLS, real identity and payments still separately gated. If a
signature, policy, path, architecture, hash, health, data or credential
check fails, preserve the new directory; do not overwrite previous tests
or clear journals/DBs. No production promotion is implied.
