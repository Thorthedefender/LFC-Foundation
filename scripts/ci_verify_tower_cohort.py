"""Dedicated manual Tower x64 TEST CI entry point; no workflow dispatch or publication.

Not wired into a workflow by this preparation. Actual use requires owner-reviewed
separate public trust, exact signed manifest and separately approved CI run.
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
from bench_update.connected_runtime import connected_arguments
from bench_update.tower_source import TowerReleaseSource,TOWER_HOST,preparation,SourceError

HEX = re.compile(r"[a-f0-9]{64}")

def verify_tower_exact(cache, expected):
    if cache.host!=TOWER_HOST or type(cache.source) is not TowerReleaseSource or type(expected) is not str or not HEX.fullmatch(expected):
        raise ReleaseError("Exact Tower TEST source, host and manifest required")
    # Carry the independent digest into the unchanged signed cache admission
    # before stage; do not accept another manifest from the same tag.
    status,directory=cache.poll(expected_manifest_sha256=expected)
    if status not in ("staged","current") or directory is None:
        raise ReleaseError("Exact Tower TEST release unavailable")
    raw=read_artifact(directory,"manifest.json",MAX_MANIFEST)
    if sha256(raw).hexdigest()!=expected:
        raise ReleaseError("Exact Tower TEST manifest changed")
    cache._verified(directory)
    digest,_=connected_arguments(directory)
    if digest!=expected:
        raise ReleaseError("Connected Tower artifact manifest changed")
    return directory

def main():
    if sys.flags.optimize:
        raise SystemExit("Exact cohort checks require enabled assertions.")
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-sha256",required=True)
    parser.add_argument("--test-public-key-hex",required=True)
    parser.add_argument("--preparation",type=Path,required=True)
    args=parser.parse_args()
    if not HEX.fullmatch(args.test_public_key_hex) or not HEX.fullmatch(args.manifest_sha256):
        raise SystemExit("Explicit exact Tower TEST trust and manifest required.")
    plan_path=args.preparation.absolute()
    if not plan_path.is_file() or plan_path.resolve()!=plan_path:
        raise SystemExit("Exact regular Tower preparation required.")
    plan=preparation(read_artifact(plan_path.parent,plan_path.name,4096))
    if probe(Path.cwd())["candidate_host_platform"]!=TOWER_HOST:
        raise SystemExit("Actual x64 CPython 3.12 fixture host required.")
    key=bytes.fromhex(args.test_public_key_hex)
    with TemporaryDirectory(prefix="lfc-tower-manual-cohort-ci-") as td:
        root=Path(td);path=root/"test-public-key.bin";path.write_bytes(key)
        cache=GitHubBenchCache(root/"cache",TowerReleaseSource(plan),key,TOWER_HOST)
        directory=verify_tower_exact(cache,args.manifest_sha256)
        # Same isolated integration entry points as the historical x64 CI.
        for name in ("connected_runtime_integration.py","supervisor_integration.py"):
            run([sys.executable,"-E",str(ROOT/"tests"/name),str(directory),str(path)],
                cwd=ROOT,check=True,timeout=900)
        print("Exact local Tower x64 synthetic cohort checks passed:",args.manifest_sha256,flush=True)
    return 0

if __name__=="__main__":
    try:
        raise SystemExit(main())
    except (ReleaseError,SourceError,OSError,ValueError):
        raise SystemExit("Tower TEST input review denied.") from None
