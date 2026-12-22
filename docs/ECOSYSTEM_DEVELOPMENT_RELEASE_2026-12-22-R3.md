# LFC current development checkpoint — all four native clients

**Development and isolated synthetic test evidence, not owner acceptance or production.** Updated 2026-12-22. The earlier six-repository tables in ECOSYSTEM_HANDOFF are historical. Current exact source-and-artifact cohort is the following; Foundation runs as shared libraries, not a mandatory central service.

| Lane | Version | Exact source commit | SHA-256 artifact |
|---|---|---|---|
| foundation-core | 0.1.0-dev.21 | `4e51f7d9b8879f00fb26ca36579f277453e1b7e2` | `82cb4dbd02bad5912f2784e9e9e3344da4f83ce6cb698485f5ca2099f22dfd9b` |
| foundation-shared | 0.1.0-dev.21 | `4e51f7d9b8879f00fb26ca36579f277453e1b7e2` | `3ab9d767315d684b865606b8fa144332ad5144f34b3aa561c0015f80a3fd5191` |
| foundation-legacy-core | 0.1.0-dev.18 | `b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8` | `3d7fed1818023b65822916550f2f2d982a778fd0f3fe56d5b3a673f453676999` |
| foundation-legacy-shared | 0.1.0-dev.18 | `b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8` | `8a494a29863d56667c82d8b5f9e93d4c8cfb8758b339cb8e64c7cf1c14a4ffe3` |
| staff-service | 0.1.0-dev.20 | `74b597d63590f774fb79ee3ed4f4291f64f6da33` | `516e4eba29eed19a52220d1ec074fd3ab7aeab811cb1c0df9e63fc13538e6799` |
| registration-service | 0.1.0-dev.20 | `5c5db32af3bca54e14401e4255a6f16e8a1774f8` | `6de9cac8d8c28f7bb42d3f1a2ea5f48f19fe0ddda49ebf0af91d0c1ad99ed08b` |
| website-service | 0.1.0-dev.15 | `5590d91ca4ff958c7376ae790af1963d8b78ad45` | `53dfa5b5287756f6a45c5daef100284e051d424e5ab5f61ec061a1b87cdf1eb5` |
| owner-service | 0.1.0-dev.11 | `628598d334e18bda694d334c92adbf644c555e88` | `5ffca1d503db6ebf31be50125752d8a0a8214e949f21709f7b7a199e60fe5078` |
| staff-windows | 0.1.0-dev.14 | `c124b739745458bc541bac5f7022e9870d377a2f` | `1e3f275c0c10dc374b9937f10a57a5cb86278f0a28a0b915d025bd7e3a61572f` |
| attendee-staff-android | 0.1.0-dev.15 | `215c0de8e079634bb6e2c62b1cd29038f85de41c` | `cbca14351081764921d0e5564d7454d0244ac176cb6e65a63095c7e9d9ef651e` |
| owner-windows | 0.1.0-dev.6 | `4895c3d81f7380d394bd5433bd667391d1ac523f` | `a887b12a0b2970bb42c924218cae191f0f209d8fdefebcb17a123ee70d2eb45c` |
| owner-android | 0.1.0-dev.7 | `bec03d150e79c9743786d727a776d98e837e01df` | `89b0df77225b5876137b087742d8411ba9b710a76c0f401cc66893fe2e7265a7` |

Separate Foundation34 signed bootstrap source `0fd763f966c1ea17622b13f37fa4b5f2df47d5fc`, PYZ SHA `93450d56e43dcf5a59f3ff05bf5c90db0d229508bc778104de2adf8b77b1fac7`, shared archive SHA `7323ed3a39608bab5ca67140632837aea6153709d91709cdc125f1aa3bd622ba`; historical Foundation18/21 owning-runtime pins deliberately unchanged.

- Same-event four-service fixture: Staff/Reg/Website own independent domain authority, Master read summary and registered disposable targets; ten exact scoped TLS lanes and four independent short-lived public profiles. Owner local proof renewal native scopes preserve fresh MFA; no HTTP refresh endpoint.
- Android attendee/staff dev15 and dedicated owner Android dev7 actual portable TLS workflows passed. Native APK signatures are disposable test signatures; previous installed builds may require separate data-preserving resolution if signatures differ.
- Staff Windows dev14 and owner Windows dev6 private signed profile imports, exact native role/device/scope/typed routes; real portable C++ workflows against exact provider artifacts and reproducible x64 CNG/Schannel PE. Windows native TLS1.3 and physical private LAN still require owner test. The exact source Win32 importer is shared byte-identically in both clients; Foundation34 profile and transport core is independently pinned. Temporary owner test proof refresh remains a local operation.
- Earlier physical Pi 2 diagnostic startup and continuity/restore passed. New signed ARM313 updater rollback and connected native test cohort must run on actual Pi and actual Windows/Android; local simulated ARM lane is not device acceptance.
- Foundation34 204 Python, 11 Node, 176 native receipts, 41 profile/TLS cases and portable targets/CLI/reproducibility. Rule 1.1 native static Schannel libcurl exact source and repeat-built library, no global trust or TLS bypass; dependency selection pending target tests.
- No GitHub Actions, real funds, live identities, official signing, internet exposure or production rollout. Final product approval belongs to Thor.

Signed ARM313 test cohort: release `4ece50e9-6571-402a-89e3-2a7d6bc00e5b`, manifest SHA-256 `9d366d3c7cbf936f911df7f13d87bbd30f6b33fee73ff2a1321d1b2d8eefd790`, Ed25519 test public key SHA `51927a69ead5eef40208f57fad194934bd6cc153dea19f508519555f1eef0cd9`, P-256 test point SHA `af69628e4b8d1234d19ead468af6ca7a4bb9e3c6c2a67478c4091c852d9d4869`, expires 2026-12-23 22:04:26 UTC. Exact signed set and all four receipts verified. Packaged shared native actual TLS fixture with owner proof rotation and same-event summary passed locally under CPython 3.13; actual diagnostic service activation/rollback/replay denial on x64 CPython3.13 with ARM lane **simulated**, not an actual Pi. Staff Windows14 signed test package independent-key/tamper and rollback passed. No production channel, no OS installation or Actions.
