# Round 4 — Master physical-key MFA proposal

**Status:** owner-directed design requirement; hardware and implementation review pending (2026-12-29). Supplements R4-07, R4-13, R4-14, R4-15 and the R4-11/18 acceptance matrix. No change to ordinary Staff or attendee authentication.

## Goal
Require all three independent checks to enter dedicated Master controls:
- Owner credentials (username and password).
- A current six-digit code from the owner's authenticator application.
- A separately enrolled physical contactless or USB security token.

A readable static RFID/NFC identifier or stored SHA-256 digest alone is not evidence of non-copyability. Prefer a standards-based cryptographic hardware authenticator with a non-exportable key and fresh proof of possession (for example, FIDO2-compatible NFC/USB hardware). The exact existing tag capabilities, Android/Windows reader compatibility, and final hardware choice need review. A static tag must not be represented as a cryptographic authenticator. Password and OTP do not substitute for the physical token, even if both are valid.

## Acceptance and lifecycle
- Review the physical token capability and platform compatibility before selecting an implementation. Preserve the approved native device binding, private network and control-level restrictions. Location never replaces authentication; no new remote access is authorized.
- Use the dedicated Master Windows and Android clients and the authoritative owner authentication service consistently. Require the physical token when establishing Master access and fresh owner authentication for sensitive approvals under existing policy.
- Owner-controlled enrollment and a separately enrolled, securely stored backup physical token; explicit lost-token revocation and independently reviewed recovery. No recovery or fallback silently reduces required checks. No private key, OTP seed, recovery code or password in reports, repositories or chat.
- Demonstrate successful sign-in using all three checks only in independently approved TEST; verify that missing or unavailable checks fail closed, that expired authentication is not represented as current, and that token loss/revocation and backup access follow reviewed policy. Record actual device acceptance separately from local tests.
- Keep current R4 Level 0–2 network constraints and future R5 restrictions unchanged. Level 5 remains physical-machine-console-only. The physical token is an additional authentication requirement, not authority to execute operations.

Reference: [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html). Authentication method and product control levels are distinct.

This document records the owner's intended MFA design, not authorization to purchase hardware, enroll credentials, alter existing trust, change network access, implement or activate privileged controls, sign releases, run CI, or deploy. Review the exact hardware and design before implementation.
