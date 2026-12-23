# Round 3 pairing development checkpoint — 2026-12-23

Owner-approved scope: [Round 3 objectives](DEVELOPMENT_ROUND_3_OBJECTIVES.md).
Sequence8 remains the completed Round 2 physical test record, not a
stable trust root. This is a new isolated development checkpoint. It
does not authorize using the new disposable release on the actual Pi.

| Component | Version | Exact artifact source commit |
|---|---|---|
| Foundation core/shared | dev65 | `d57bba659e6f349414e3659c346775a4575e848f` |
| Historical Foundation presentation | dev18 | `b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8` |
| Staff service | dev33 | `b3f288944c6c5954e122db0d60552b8415601e8d` |
| Registration service | dev28 | `e47d3e0905ccf917f53dae55f57cf8b366fdb7d7` |
| Website service | dev30 | `594873c85d6cd861152079e76be6db263d9b02ca` |
| Owner service | dev27 | `bea8dbc5419967c81bc13496ba0802f6030f671d` |
| Staff Windows | dev31 | `c9dca97c65d2b04c968e35ec724b8f75cc1a27ef` |
| Attendee/staff Android | dev25 | `696023b18b93376d8633e617c3a8b6ac305d6fcd` |
| Master Windows/Android | dev19/dev17 | `f53beb29d9f6a35758ed4139befffb50e1b72728` |

The F65 artifact source and subsequent host-only Foundation PR135
(021.04, `2e3810788a80a3926bbad0f01b03434d9da6a8c5`) are separate.
Native source repins verified byte-identical rebuilds. See the
[exact connected pairing and signed test witness](transactions/021.04-ROUND3_CONNECTED_PAIRING.md)
for hashes of both manifest candidates, the tested exact cohort, and
the full locally verified scope. All provider source/contract hashes
remain available in the independent consuming configuration pins and
signed manifests; no runtime is installed from this handoff.

Nine-digit audience-bound one-use manual pairing and Android QR scan
with explicit independent certificate/origin preview were verified on
actual isolated TLS. Ordinary Android native physical scan, Windows QR
scan, stable app signing and actual owner ULA remain gates. Stable
disposable TEST signing with a real normal watcher accepted different
compatible artifacts and retained databases; signed unreviewed
candidate rollback, rejected failed CI and replay denial passed in local
service execution using fabricated CI evidence and offline transport.
No actual CI, official signing, user trust rotation, physical Pi
auto-fetch or production. Existing linked migrated-generation guard
remains unchanged.

## Later Round 3 owning-service witness (021.08)

The [Registration schema13 boundary evidence](transactions/021.08-REGISTRATION_SCHEMA_BOUNDARY.md) records exact Reg29/Website32/Owner28 artifacts against F65/Staff33. A fresh isolated signed host is healthy; the ordinary watcher correctly rejects implicit schema12→13 updates and retains the prior release. Explicit owning copy-only migration preserves the original database. This is not a replacement for the immutable sequence9 pairing cohort, not a new native kit, and not an approved existing-host generation.

Stable TEST Android signing tooling is documented in [021.09](transactions/021.09-STABLE_TEST_ANDROID_SIGNING.md). The prior disposable signer is unrecoverable; same-signer version-upgrade eligibility is verified locally. Actual owner-held signer setup, physical update and data preservation remain unapproved physical gates.

Owner29 registered status and independent host relay are later host-only witnesses, not a replacement for the signed sequence9 kit. See [021.10](transactions/021.10-INDEPENDENT_OWNER_STATUS_RELAY.md) for exact owner artifact, local TEST status contract and remaining native/physical setup.
