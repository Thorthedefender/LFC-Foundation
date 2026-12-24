# Round 3 — native Staff accounts (021.22)

Exact signed TEST-cohort host adapter only; Foundation65 shared runtime and
service binaries are unchanged. Staff36 owns invitation, membership,
authentication, MFA, password revision, scopes, role epoch and audit.
The reviewed host enables this adapter only with exact F65, Staff36 and
Reg30 artifacts in the signed connected projection. Unknown/historical
cohorts continue their existing pairing behavior.

## Operator workflow

Start the existing disposable account session with the separately reviewed
signed cohort. In its **local interactive terminal**, option 8 enrolls a
training Staff account. This is not available as an HTTP or tile action.
Confirm the explicit TRAINING prompt, choose a synthetic `test-...` login
and one ordinary role (volunteer, registration desk, badge operator), then
enter a unique synthetic password (15+ characters) twice. Scan the
locally displayed authenticator setup QR into a temporary LFC TEST entry
(SHA1, six digits, 30 seconds), or choose the manual base32 seed fallback.
Enter the current code in the local terminal. Never share or capture the
QR or seed; remove the temporary authenticator entry after testing.
Do not use any real name, password, authenticator entry, or account data.
The training adapter creates the existing provider-owned invitation,
using two independent synthetic reviewer principals in the disposable
fixture; it never exports the reviewer proofs or invitation secret.
The provider consumes the current TOTP period during enrollment, so wait
for the next code before signing in. Real test-device enrollment uses
UTC wall time throughout the exact combined cohort (event and sale windows
are generated relative to its UTC date). Historical pairing-only cohorts
retain their fixed synthetic clock. No fallback or
recovery bypass. On stop, the disposable account and wrapping key are lost.

## Exact native HTTPS contract

Use the existing private verified bench TLS origin and independently
verified certificate. Native lanes are distinct:
`/connection/v1/windows-staff/local-account/` and
`/connection/v1/android-staff/local-account/`.

GET `status` with no body or bearer returns profile, client, staff realm,
account_login, invitation_only, mfa=totp, fixed scope (org,event),
session_persistent=false and production_authorized=false.
Every other supported command is POST with canonical JSON (1–4096 bytes)
and exact content framing. No cookies, browser origin, forwarded headers,
Reg proof, scope/client override, arbitrary routes, or redirects.

| command | exact body fields | bearer |
| --- | --- | --- |
| login | handle, password, otp | none |
| account | none (empty JSON object) | Staff gateway |
| logout | none | Staff gateway |
| change-password | current_password, new_password, otp | Staff gateway |
| console/session-info | none | Staff gateway |
| console/shifts | none | Staff gateway |
| console/shift-apply | shift (UUID) | Staff gateway |

Login returns actor_id, handle, client, realm, org, event, role, staff_mfa,
scope_hints, expires_at_epoch, remaining_seconds, access_token.
Account returns the same shape **without** access_token. Access is bounded
by both the owning Staff access expiry (1600s maximum) and the disposable
gateway's remaining lifetime (900s maximum). Client verifies the
returned realm, client, scope and positive finite lifetime; never save
the password, TOTP or access proof. Treat scope hints only as owning
membership navigation hints, not permission to invoke an unsupported
route. Registration desk/badge operator accounts may sign in and read
their own session context, but cannot use Registration commands through
this adapter. They need a separately reviewed, audience-specific owning
Reg secondary proof. Volunteer shift read/apply is independently checked
by Staff. No privileged HR grants, enrollment, owner API, arbitrary
scope selection or cross-provider access is exposed from this adapter.

The returned random bearer is bound in memory to observed peer and
specific native client; it is not the owning Staff credential.
Each protected call revalidates the owning account and session context.
Password rotation requires a new TOTP and revokes both owning audiences;
logout removes the local gateway proof. On an unknown rotation response,
the gateway proof is discarded and fresh login is required.
Live provider tokens, passwords, seeds and proof files are not exported.
Certificate trust comes from the separate local test setup.

## Validation and limits

Local actual TLS witness uses the exact signed twelve-lane cohort with
F65 / Staff36 / Reg30 / Website34 / Owner32 and Windows31 / Android26 /
Master Windows21 / Master Android19. It verifies invited enrollment,
same-step replay denial, separate native client/peer scope, own shift
read/apply and repeated request, role-limited access, bearer separation,
pairing and attendee isolation, reviewed role epoch and offboard invalidation,
rotation invalidation across both clients, re-login and logout. The exact
Android26 paired portable client probe also passes against the new UTC clock. The full existing paired, public Website,
Master and attendee regressions run in the same fixture.

Native Staff GUI integration, persistent selected-generation credential
stores, hardware tests, real reviewer/account lifecycle and actual
production deployment are **not** provided by this host adapter.


### 021.24 — authenticator setup without typing the seed

Local terminal option 8 now defaults to a standard TOTP authenticator QR
created from the exact synthetic handle and a fresh 32-byte training seed.
The verified vendored encoder is reused independently; choose M for
manual base32 fallback. Nothing is written to a file, web page, remote QR
service or LAN enrollment route. The operator must still enter the current
six-digit code, and enrollment consumes that period. Independent pinned
ZXing decoding of three fixed fake seed vectors reproduced the full
expected authenticator URI, label/issuer, SHA1, digits and period; invalid
handle/seed lengths denied. Actual phone authenticator enrollment pending.
