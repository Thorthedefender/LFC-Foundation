"""Manual-only workflow check of exact signed x64 synthetic bench package.

This tool reads the fixed approved-tag release source; it never dispatches a
workflow, writes/publishes a release, or generates CI approval evidence.
"""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
import re,sys

from build import ROOT
from bench_preflight import probe
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST,ReleaseError
from lfc_foundation.release.artifacts import read_artifact
from bench_update.cache import GitHubBenchCache
from bench_update.github_source import GitHubReleaseSource
from bench_update.connected_runtime import connected_arguments

HOST="linux-x86_64-cpython312"
HEX=re.compile(r"[a-f0-9]{64}")


def verify_exact(cache,expected):
    if cache.host!=HOST or type(expected) is not str or not HEX.fullmatch(expected):
        raise ReleaseError("Exact reviewed x64 local test manifest required")
    status,directory=cache.poll()
    if status not in ("staged","current") or directory is None:
        raise ReleaseError("Exact approved-tag release not available")
    raw=read_artifact(directory,"manifest.json",MAX_MANIFEST)
    if sha256(raw).hexdigest()!=expected:
        raise ReleaseError("Staged release differs from workflow input manifest")
    cache._verified(directory)
    digest,_=connected_arguments(directory)
    if digest!=expected:raise ReleaseError("Connected artifact manifest changed")
    return directory


def main():
    if sys.flags.optimize:raise SystemExit("Exact cohort checks require enabled assertions.")
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-sha256",required=True)
    parser.add_argument("--test-public-key-hex",required=True)
    args=parser.parse_args()
    if not HEX.fullmatch(args.test_public_key_hex) or not HEX.fullmatch(args.manifest_sha256):
        raise SystemExit("Explicit exact test trust and manifest required.")
    if probe(Path.cwd())["candidate_host_platform"]!=HOST:
        raise SystemExit("Actual x64 CPython 3.12 fixture host required.")
    key=bytes.fromhex(args.test_public_key_hex)
    with TemporaryDirectory(prefix="lfc-manual-cohort-ci-") as td:
        root=Path(td);path=root/"test-public-key.bin";path.write_bytes(key)
        cache=GitHubBenchCache(root/"cache",GitHubReleaseSource(),key,HOST)
        directory=verify_exact(cache,args.manifest_sha256)
        # Both checks run against the staged exact bytes and generated isolated
        # local CI simulation only. Actual workflow status is observed by the
        # independently approved CI gate, not asserted by this script.
        for name in ("connected_runtime_integration.py","supervisor_integration.py"):
            run([sys.executable,"-E",str(ROOT/"tests"/name),str(directory),str(path)],
                cwd=ROOT,check=True,timeout=900)
        print("Exact local x64 synthetic cohort checks passed:",args.manifest_sha256,flush=True)
    return 0

if __name__=="__main__":raise SystemExit(main())
