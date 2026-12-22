# Foundation Transaction 003 — Shared identifiers, timestamps, currency and serialization

**Status: functioning Python and Node shared value contracts, development version 0.1.0-dev.3.** Base [002](002-GOVERNANCE_AND_DEPENDENCY_INVENTORY.md), merged [PR #22](https://github.com/Thorthedefender/LFC-Foundation/pull/22) `205bddfed8efb46f296b89591813e7a6ebb56662`. Scope according to 000.08/.11/.13/.19 and modular-code standards. Native platforms still require corresponding implementation/test at consumer gates.

## Implemented
- Separate Python and Node error, identifier, timestamp, Money and serialization modules; canonical UUIDv4 strict parse and approved standard runtime generators, no UUID-as-secret.
- UTC millisecond timestamp profile: calendar-valid YYYY-MM-DDTHH:mm:ss.SSSZ, years 0001–9999; reject offsets/local/invalid date/leap-second or noncanonical input. Python timezone-aware conversion rejects sub-millisecond precision rather than truncate; Node Date millisecond precision.
- Exact signed integer minor-unit Money; USD-only initial synthetic profile, safe range ±9,007,199,254,740,991, same-currency checked add/subtract, overflow/type/unknown currency rejection. No actual charge, tax or financial settlement.
- LFC canonical JSON subset: UTF-8, null/bool/exact safe signed integer/string/list/object, Unicode keys sorted by Unicode code point (UTF-8 byte order equivalent for valid scalar sequences); deterministic compact bytes, no floating/non-finite/unsafe numbers or unpaired Unicode surrogates, bounded nodes/depth/key/string/total bytes, reject duplicate keys and noncanonical raw representation including whitespace, alternate numbers, negative zero, BOM, reordered keys/escapes. Decoder compares exact re-encoded bytes; not general inbound HTTP JSON parser or claim of RFC 8785 compatibility. Python stdlib json and Node JSON.parse/JSON.stringify with bounded canonical traversal; no invented cryptography.
- Shared synthetic fixtures `fixtures/values-v1.json` independently exercised in Python and Node; Node runtime selected only as Foundation local test/development platform, provenance and official license reference recorded (interpreter not bundled). Python zipapp contains Python value library; JS module sources run via Node, independent packaging/release and native adapters later. README updated.

## Actual local verification (2026-12-22 UTC)

Linux x86_64 Python 3.12.16 and Node 24.24.0, exact 002 checkout. Initial full suite caught brittle candidate test assuming registry index 1 was unselected; changed it to select an actual unselected record, preserving negative behavior. Rerun `python3 scripts/check.py` passes **42 Python + 7 Node tests (49 total)**, including previous 34 Python, format/type/calendar/overflow, random ID sample of 1,000 per runtime, identical golden canonical wire bytes (numeric/non-Latin/astral keys), invalid wire/malformed/oversize/cycle, money exactness and regression cases. Byte-identical double build of Python package SHA-256 `b26c9c9e4be408d7b5b918265e639391ab12a2483656ef408750ba4ca247559c`, isolated packaged value import/canonical result and prior doctor/config/inventory checks pass. No external package installed and no Actions. No application service, browser, Java/C++ native build, credential or payment test claimed.

## Rollback and next

Reviewed revert of package/source preserving previously pinned consumers and fixture compatibility. No authoritative data touched. Next **004 — Schema and API contract tooling, version negotiation and compatibility**. Final product approval remains Thor's; separate production/payment and Actions approvals remain.


**Owner review recorded:** Thor confirmed Transaction 003 green on 2026-12-22T06:54:53Z; recorded in 004 registry update. Final product acceptance remains separate.
