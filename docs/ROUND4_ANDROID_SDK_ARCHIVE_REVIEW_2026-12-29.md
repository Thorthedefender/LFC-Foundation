# Round 4 Android SDK archive review — 2026-12-29

R4-07 / R4-08 / R4-09 / R4-18: acquisition only. Owner approved both preparations on 2026-12-29 at 10:41:22 CST. The standing Android test-toolchain pin was reviewed at LFC-Android commit `8491bb732e5055852a58ecb2b022053f97aa013b`, config blob `0ef11a18a7aa00b75a5b415b41d1268f87765686`.

Official catalog: https://dl.google.com/android/repository/repository2-1.xml
Catalog SHA-256: `2bc88b47f725b3c9085e88b7e7e43ec2a9164a51bbea40130d33f1b6bea4806e`.

| Official archive | Catalog bytes / downloaded bytes | Catalog SHA-1 / downloaded SHA-1 | Independently pinned and downloaded SHA-256 |
| --- | ---: | --- | --- |
| platform-35_r02.zip | 64273788 / 64273788 | 0bb560a90a7a2cbd0dd8348224d518b638fe7949 | 0988cacad01b38a18a47bac14a0695f246bc76c1b06c0eeb8eb0dc825ab0c8e0 |
| build-tools_r35_linux.zip | 61958799 / 61958799 | 2cfaa0bbb2336e9ec18ed3ecea84fa2e2af607bc | bd3a4966912eb8b30ed0d00b0cda6b6543b949d5ffe00bea54c04c81e1561d88 |

All independently recorded sizes and hashes match. Both package catalog entries reference the Android SDK license; review applicable terms before SDK use. The exact archives were downloaded from the official repository and retained separately as local build inputs. No extraction, installation, SDK execution, APK compilation, signing, distribution, device enrollment or GitHub Actions occurred. This establishes toolchain archive identity only, not native build or physical acceptance. SDK use and exact compilation remain a separate review step.
