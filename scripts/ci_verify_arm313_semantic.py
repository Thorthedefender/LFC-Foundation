"""Manual-only exact signed ARM313 input, x64 semantic simulation, never ARM acceptance."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
import sys

from ci_verify_cohort import HEX, HOST as SEMANTIC_HOST
from build import ROOT
from bench_preflight import probe
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST, ReleaseError
from lfc_foundation.release.artifacts import read_artifact
from bench_update.cache import GitHubBenchCache
from bench_update.github_source import GitHubReleaseSource, SourceError
from bench_update.connected_runtime import connected_arguments

INPUT_HOST = "linux-armv7-cpython313"


def verified_projection(cache, directory, expected):
    raw = read_artifact(directory, "manifest.json", MAX_MANIFEST)
    if sha256(raw).hexdigest() != expected:
        raise ReleaseError("Exact ARM313 manifest review mismatch")
    data = cache._verified(directory)
    if data["host_platform"] != INPUT_HOST or connected_arguments(directory)[0] != expected:
        raise ReleaseError("Unreviewed exact ARM313 connected cohort")
    # All bytes independently verified by cache; retain immutable projection
    # for post-test comparison. No alternate signed baseline is exported.
    return tuple((row["name"], row["sha256"], row["size"]) for row in data["artifacts"])


def verify_exact_arm(cache, expected):
    if type(cache) is not GitHubBenchCache or cache.host != INPUT_HOST or type(expected) is not str or not HEX.fullmatch(expected):
        raise ReleaseError("Exact reviewed ARM313 test manifest required")
    try:
        status, directory = cache.poll()
    except SourceError:
        raise ReleaseError("Exact approved-tag ARM313 release unavailable") from None
    if status not in ("staged", "current") or directory is None:
        raise ReleaseError("Exact approved-tag ARM313 release unavailable")
    verified_projection(cache, directory, expected)
    return directory


def semantic_checks(cache, directory, public_key, expected):
    if (sys.flags.optimize or probe(Path.cwd())["candidate_host_platform"] != SEMANTIC_HOST
            or read_artifact(public_key.parent, public_key.name, 32) != cache.key):
        raise ReleaseError("Exact reviewed x64 semantic host and ARM313 trust required")
    before = verified_projection(cache, directory, expected)
    # The normal x64 integration fixtures create their own ephemeral synthetic
    # release keys/manifests in private temporary directories. These never
    # substitute for or modify the supplied original ARM313 signed artifacts.
    for name in ("connected_runtime_integration.py", "supervisor_integration.py"):
        run([sys.executable, "-E", str(ROOT / "tests" / name), str(directory), str(public_key),
             "--input-host", INPUT_HOST], cwd=ROOT, check=True, timeout=900)
    if verified_projection(cache, directory, expected) != before:
        raise ReleaseError("Original exact ARM313 input changed")


def main():
    if sys.flags.optimize:
        raise SystemExit("Exact cohort checks require enabled assertions.")
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--test-public-key-hex", required=True)
    args = parser.parse_args()
    if not HEX.fullmatch(args.manifest_sha256) or not HEX.fullmatch(args.test_public_key_hex):
        raise SystemExit("Explicit exact ARM313 test trust and manifest required.")
    if probe(Path.cwd())["candidate_host_platform"] != SEMANTIC_HOST:
        raise SystemExit("Actual x64 CPython 3.12 semantic simulation host required.")
    key = bytes.fromhex(args.test_public_key_hex)
    with TemporaryDirectory(prefix="lfc-arm313-semantic-ci-") as td:
        root = Path(td); public = root / "test-public-key.bin"; public.write_bytes(key)
        cache = GitHubBenchCache(root / "cache", GitHubReleaseSource(), key, INPUT_HOST)
        directory = verify_exact_arm(cache, args.manifest_sha256)
        semantic_checks(cache, directory, public, args.manifest_sha256)
        print("Exact original ARM313 signed input; x64 semantic simulation only:", args.manifest_sha256, flush=True)
        print("ARM execution, ABI compatibility and physical acceptance NOT tested. No CI approval/signing evidence generated.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
