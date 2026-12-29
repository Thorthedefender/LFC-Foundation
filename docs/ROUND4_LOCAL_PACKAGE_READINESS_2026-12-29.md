# Round 4 package readiness and owner gate checkpoint — 2026-12-29

This is a noninstalling local build witness, not a signed candidate,
publication, migration or deployment approval. The five reviewed
repository build entry points ran twice from exact source; package files
were inspected as ZIP data only, never executed. Current seven working
heads were read back independently. The earlier 021.86 aggregate
307/307 fixture results refer to its own pinned cohort. The three later
Foundation transactions brought the cumulative local-check total to 323,
not an aggregate rerun at these later heads.

## Exact source cohort

| Repository | Working branch head |
|---|---|
| Foundation | c94a5b390265251921e5cbd8346b74c14835884c |
| Master | d6f6c0457795483cfa170d1708153f4f2cb4f1ed |
| Staff | 2588c14f016d9ddc39e47e444ea630cc941bd84b |
| Registration | 8f5ca93503a1d0fa55caea790474066a386b0222 |
| Website | 5c48ea6bea3bd6a224f4863f88250216d2c8c845 |
| Windows | 903609f0bc8099f06fcaa9828a38a82b3b67afeb |
| Android | 8491bb732e5055852a58ecb2b022053f97aa013b |

## Actual archive builds

461 tracked source/build blobs (126 Foundation, 68 Master, 103 Staff,
79 Registration, 85 Website) matched the reviewed Git trees before
building. No additional package-eligible source files were present.
Each repository's existing scripts/build.py was run with an otherwise
empty disposable output directory. The two output ZIPs per service were
byte-identical, with complete CRC checks and unique member names.

| Archive | SHA-256 | Size bytes | Members |
|---|---|---:|---:|
| lfc-foundation-0.1.0-dev.65.pyz | b3e72c21090a9852e17a48b9a8ca8f65694b5616e54a7134ebee353ef0babfe1 | 430826 | 126 |
| lfc-thor-master-control-panel-0.1.0-dev.38.pyz | 0e486434afd7ac719ccb95d6b1f5b396e5096caf504896b2a96525f417da9332 | 278390 | 68 |
| lfc-staff-system-0.1.0-dev.38.pyz | 8f151b264e5f894772fe2f005607cec9b5c74e3148720788fe2ed50910c94787 | 449929 | 103 |
| lfc-reg-system-0.1.0-dev.33.pyz | 96abf5592e80e2d9e72335b0a2d7e8132fd7680cbaf7c90e0bcf3168ad0999aa | 340402 | 79 |
| lfc-website-0.1.0-dev.38.pyz | 5d341d5573281004d67c8102609a391ac5bd1a5ce2921b44fb7bfa6d206b90fe | 395740 | 85 |

Five archives built and independently reproduced, **not** a coordinated
release. No signing, publication, install or execution.

## Exact prior release comparison

Read the currently published TEST manifest without changing the approved
channel. Its sequence 9 SHA-256 is
bb0d5e107730890614e52ab10ecbbfa126f14649deea9c227ab214311d258485,
matching the independent Round 3 acceptance digest. The prior published
Foundation-core bytes match the new core archive; the newer Master
service 38 archive matches the existing exact native provider pin
0e486434afd7ac719ccb95d6b1f5b396e5096caf504896b2a96525f417da9332.

Staff dev.38, Registration dev.33 and Website dev.38 now have different
bytes from the already-published same-name/version assets. They must
not be promoted as interchangeable builds. Foundation shared source also
has later operator tools; the exact core staying identical does not make
the shared archive unchanged. Before a coordinated candidate, allocate
distinct development versions to changed artifacts, regenerate exact
dependency/contract and source receipts through the normal reviewed
build process, and compare the complete signed candidate to the prior
channel without replacing old evidence. Do not modify trust or
pin-verification rules just to make test builds pass.

## Major gate sequence

1. Finish exact unsigned package-version/compatibility preparation.
   Actual Windows cross compiler (pinned LLVM-mingw 23.1.6) and static
   curl build input, Android SDK/platform 35 + build-tools 35.0.0,
   and exact committed Foundation shared inputs are not available in the
   current local validation configuration. Portable checks are not native
   builds. Review toolchain acquisition and exact pins separately.
2. Review the actual CI request before dispatch. Foundation's existing
   dispatch-only local check runs scripts/check.py, not the full
   Round 4 cross-repository witness. The existing signed-cohort
   workflows operate on independently reviewed TEST signed artifacts.
   No fresh Round 4 signed candidate is present; do not claim coverage by
   rerunning the old sequence 9 or old source input.
3. Confirm the actual designated server, inventory/isolation review and
   scope of a disposable TEST mock-up distinct from existing services,
   data and the Pi bench. Prepare the reviewed deployment/recovery plan
   before any install or network change. Owner authorization remains
   separate.
4. Actual Master Windows and Android device acceptance and owner
   credential enrollment require Thor's participation; independently
   review device/network prerequisites and exact packages. He enters and
   retains credentials privately, including MFA and recovery material.
   No production credentials, secret transfer, public exposure,
   weakened controls or inferred acceptance.

Round 4 is not complete. The 19-objective approval remains the scope,
not authorization to perform any of the held external actions.
