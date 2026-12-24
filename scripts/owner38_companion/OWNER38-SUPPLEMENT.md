# New disposable Owner38 TEST preparation

Never install this over an existing bench or copy it into one. The earlier
Owner37 physical test remains independent. Read START-HERE.md and
OWNER37-SUPPLEMENT.md for the original stages, then follow this route
instead of the earlier route selection. Actual owner-held TEST signing,
publication, each manual CI workflow, exact CI output review, and
publication of signed evidence still require separate approval.

## Choose only one path before setup

| Track | Exact stages | One-shot rollback |
|---|---|---|
| Standard | 1 / 2 / 3 / 4 / 5 / 6 / 7 / 9 | Stage 4, recover at 5; normal 7 and 9. |
| Owner38 focus | 1 / 2 / 3 / 6 / 7 / 9 / 10 | Skip 4, 5 and 8; normal 7; stage 9 rollback, recover at 10. |

Stage 8 is not part of either Owner38 route. Do not run it. Both routes
require exact original recovery generation 6 and normal Owner37 stage 7.
No direct stage 6 to 9 continuation. The one-shot marker and journal are
never cleared or reset, even if the test is interrupted.

For standard, use the standard Owner37 path through observed stage 7.
For Owner38 focus, use the original guide through observed automatic stage
3, skip 4 and 5 completely, do D and E through committed generation 6,
then use normal stage 7 publication and CI with **no** fault plan at 7.
In both cases ensure no bounded sessions active before an update.

## New exact Owner38 stage 9

On the trusted signing host, not Pi:

    bash sign-candidate.sh owner-inventory "$HOME/lfc-round3-signers/test" "$HOME/lfc-r3-owner-inventory"

Verify with `check_signed_input.py owner-inventory`, independently
record the exact manifest and public key identities. Do not copy these
artifacts to the Pi. The new CI draft pins a different reviewed host
source; re-review the exact workflow/ref and policy before approving.
The previous CI policy and evidence are not transferable to this kit.
Use CI-REVIEW.md for each separate approval/sign/publish gate.

For Owner38 focus only, before publication, after confirming actual
current 7 and reviewing the exact new 9 candidate hash, use the onsite
Pi terminal to arm the one-shot (not an update command):

    bash bench.sh --recovery arm-rollback-rehearsal \
      --expected-current-manifest-sha256 REVIEWED_SEQUENCE7_MANIFEST_SHA256 \
      --expected-candidate-manifest-sha256 REVIEWED_SEQUENCE9_MANIFEST_SHA256 \
      --confirm-test-rollback-rehearsal

Publish only with separate approval. Watcher must fetch exact signed and
CI-reviewed bytes autonomously without SSH, USB, copying or forced
update. For standard, observe normal current 9 and unchanged consumed
marker. For focus, observe actual verified post-start rollback to 7 with
highwater 9; rejected CI is not rollback. Confirm marker consumed and
previous exact selected generation retained before signing stage 10:

    bash sign-candidate.sh owner-inventory-retry "$HOME/lfc-round3-signers/test" "$HOME/lfc-r3-owner-inventory-retry"

Verify with `check_signed_input.py owner-inventory-retry`; separately
approve all publication and CI steps, observe autonomous 10 activation
and restart. Do not rearm. Standard stops at 9. Preserve all evidence
and state; on unexpected state stop, do not clear the journal or DBs.

## Acceptance boundaries

Current software 9/10 must differ from retained generation anchor 6.
Verify exact predecessor 7 link, same selected v3 and frozen v2 stores,
native/browser recovery and one-shot replay denial. Master Windows24
and Android22 are **unsigned development artifacts**, not OS-signed apps.
Actual device acceptance requires approved stable signing, actual private
IPv6 ULA/key registration and fresh owner MFA. Optional separate read-only
owning-store inventory relay: Foundation 021.63–021.64 and Master
015.39–015.40; default-disabled scope, exact selected artifact, distinct
loopback TLS/proof configuration. No arbitrary DB access or actual
production configuration. Physical acceptance is not established by local
signed simulations or ARM313 input admission/x64 semantic tests.
