# Round 4 — Windows native build preparation, December 29

**Local compile-only evidence; not a Master executable or deployment.**
Owner approved acquisition of the exact existing Windows toolchain
archives and then isolated compilation of the existing pinned static
library. The build did not touch any actual target host, launch any
Master client, change a dependency pin, sign, publish a release or
dispatch CI.

The exact Master working source remains
`d6f6c0457795483cfa170d1708153f4f2cb4f1ed`. Its two native
client input pins refer to Foundation dev65 and Master service dev38.
The existing exact Foundation core and Master service packages were
independently rebuilt earlier; the published historical Foundation
shared archive was obtained as data only, matched to its separate
reviewed source pin and verified by size, digest, duplicate-free
archive directory and CRC. This is not release admission.

| Existing pinned input | SHA-256 |
| --- | --- |
| Foundation dev65 core | b3e72c21090a9852e17a48b9a8ca8f65694b5616e54a7134ebee353ef0babfe1 |
| Foundation dev65 shared | af000cbf2aa62a6a3c876aabf6d8627789a939cc8aab72aee8a9061b9972be63 |
| Master service dev38 | 0e486434afd7ac719ccb95d6b1f5b396e5096caf504896b2a96525f417da9332 |

All three existing pinned shared metadata entries and ten owning
native contracts were verified against the respective native client
pins, actual archive contents and local source bytes. This does not
resolve new owning Staff/Registration provider version provenance
or establish the new seven-repository release admission.

## Approved exact upstream input and build

| Archive | Size | SHA-256 |
| --- | ---: | --- |
| [LLVM-MinGW 20261117 UCRT Ubuntu 22.04 x64](https://github.com/mstorsjo/llvm-mingw/releases/tag/20261117) | 84,103,316 | e7a15a49a2ea95e9f3d8a9d0cfabe5052a4b10fb4777cc54de5a8c27b64bb701 |
| [curl 8.24.0 source](https://github.com/curl/curl/releases/tag/curl-8_24_0) | 3,043,492 | fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174 |

Exact sizes and digests matched the prior independent repository pins,
official upstream release metadata and downloaded compressed bytes.
Archive member names were checked against their expected roots without
extracting during acquisition review. The separately approved isolated
compile used the unchanged existing Foundation build script
(`scripts/build_windows_bench_curl.py`, exact Git blob
`bcdbcf9c8f2170265fb48238fd0e4e31124d2de8`), with a minimal
environment and fresh temporary isolated build directory.

Observed final result: exit 0, 1,062,074-byte `libcurl.a`,
SHA-256 `231398da633930727b4f9cc239643a311033cb74b057304665eae146ed886982`.
This exactly equals the pre-existing reviewed static-library pin,
not a replacement pin. Configure report showed Schannel and only
HTTP/HTTPS protocols; required third-party notice retained.

Windows toolchain input and static library preparation are now
verified for a future local unsigned native build. Actual Master
Windows build against the current source, package identity,
native device installation/acceptance, Android SDK availability,
coordinated provider package admission, and server staging remain
separate. No native application compilation or execution is claimed
by this report. Existing 345-check cohort evidence is unchanged.
