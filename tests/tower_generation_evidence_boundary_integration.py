"""Exact historical synthetic Tower original-generation status evidence boundary.

No real Tower paths, no external source calls, no CI or deployment.
"""
from contextlib import contextmanager
from datetime import datetime
import json
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]
from bench_update.cache import GitHubBenchCache
from bench_update.local_bootstrap import initialize_local, local_bootstrap_marker
from bench_update.tower_source import (
    TOWER_HOST, TOWER_TAG, TowerPreparation, TowerReleaseSource,
)
from bench_update.github_source import SourceError
from bench_update.generation_status import generation_status
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.values import decode_canonical,encode_canonical

def run(baseline, public_path):
    public = public_path.read_bytes()
    raw=(baseline / "manifest.json").read_bytes()
    manifest_sha=sha256(raw).hexdigest()
    assert manifest_sha=="feffb792a567e99bcb68944796e7d3b02a5c162f70369427dfa5a2911130e26a"
    assert sha256(public).hexdigest()=="7b7adcdc42710adc91d0188acd180af1e5addede31fc7915d0a720063e9476d3"
    manifest=json.loads(raw)
    # Historical replay in a disposable fixture only; never use this clock for admission.
    observed=datetime.fromisoformat(manifest["created_at"].replace("Z","+00:00")).timestamp()+60
    clock=lambda:observed
    with TemporaryDirectory(prefix="lfc-tower-bootstrap-fixture-") as tmp:
        root = Path(tmp) / "reserved-tower"
        root.mkdir(mode=0o700)
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-sha256", "-days", "1", "-keyout", str(key), "-out", str(cert),
            "-subj", "/CN=synthetic-tower-fixture", "-addext", "subjectAltName=IP:127.0.0.1",
            "-addext", "basicConstraints=critical,CA:TRUE"],
            check=True, capture_output=True, timeout=20)
        key.chmod(0o600)
        host, runtime = root / "host", root / "runtime"
        # Model the real reservation at a disposable directory. The original
        # validation implementation stays active; no real host paths touched.
        scratch = []
        @contextmanager
        def tracked_temp(*args, **kwargs):
            with TemporaryDirectory(*args, **kwargs) as name:
                path = Path(name)
                scratch.append(path)
                assert path.stat().st_mode & 0o777 == 0o700
                yield name
        with patch("bench_update.local_bootstrap.TemporaryDirectory", tracked_temp), \
             patch("bench_update.tower_source.TOWER_ROOT", str(root)), \
             patch.object(TowerReleaseSource, "release", side_effect=AssertionError("remote source called")), \
             patch.object(TowerReleaseSource, "read", side_effect=AssertionError("remote source called")):
            source = TowerReleaseSource(TowerPreparation(TOWER_HOST, str(root), TOWER_TAG))
            cache = GitHubBenchCache(root / "cache", source, public, TOWER_HOST, clock=clock)
            # Prove the same guard remains active throughout.
            for candidate in [root / "cache", root / "other", root / ".local-bootstrap-fixture" / "mirror"]:
                try:
                    GitHubBenchCache(candidate, None, public, TOWER_HOST)
                except SourceError:
                    pass
                else:
                    raise AssertionError("Legacy/no-source cache admitted inside reserved root")
            assert not host.exists() and not runtime.exists() and not local_bootstrap_marker(host).exists()
            result, state = initialize_local(cache, baseline, manifest_sha, sha256(public).hexdigest(),
                                             host, runtime, cert, key)
            assert result == "activated" and state["current"]["sequence"] == 1
            assert state["highwater"] == 1 and state["pending"] is None and not state["blocked"]
            assert not local_bootstrap_marker(host).exists()
            assert len(scratch) == 1 and scratch[0].parent == Path("/tmp")
            assert not scratch[0].exists() and not any(root.glob(".local-bootstrap-*"))
            assert cache.state() is None and not any(cache.releases.iterdir())
            assert host.is_dir() and runtime.is_dir()
            assert not source.release.called and not source.read.called
            def snapshots():
                return {p.relative_to(root).as_posix():sha256(p.read_bytes()).hexdigest()
                        for p in root.rglob("*") if p.is_file()}
            before=snapshots()
            args=(host,cache.root,public,TOWER_HOST)
            status=generation_status(*args,clock=clock,include_store_inventory=True)
            assert status["selected_migrated_generation"] is False and status["read_only"] is True
            assert status["activation_authorized"] is False and status["current_sequence"]==1
            assert {name:row["applied_migrations"] for name,row in status["stores"].items()}=={"staff":19,"reg":14,"website":2}
            for supplied in ("a"*64,"0"*64,"",False):
                try:generation_status(*args,supplied,clock=clock)
                except ReleaseError:pass
                else:raise AssertionError("Unrelated migration evidence silently ignored on original generation")
            assert snapshots()==before
            # A verified manifest alone does not make the journal coherent.
            state_path=host/"state.json"
            raw_state=state_path.read_bytes()
            good=decode_canonical(raw_state)
            for changed in (
                {**good,"highwater":0},
                {**good,"highwater":2},
                {**good,"last_result":"not-started"},
                {**good,"last_result":"activating"},
                {**good,"last_result":"unknown"},
                {**good,"last_result":"manual-recovery-required"},
                {**good,"highwater":2,"last_result":"activating",
                 "pending":{"previous":good["current"],"candidate":good["current"],"continuity":"a"*64}},
            ):
                state_path.write_bytes(encode_canonical(changed))
                corrupt=snapshots()
                for inventory in (False,True):
                    try:generation_status(*args,clock=clock,include_store_inventory=inventory)
                    except ReleaseError:pass
                    else:raise AssertionError("Inconsistent journal falsely verified: "+str(changed["last_result"]))
                assert snapshots()==corrupt
            # A coherent completed rollback retains an older selected release
            # while preserving the higher attempted sequence.
            state_path.write_bytes(encode_canonical({**good,"highwater":2,"last_result":"rollback-verified"}))
            rollback=snapshots()
            result=generation_status(*args,clock=clock,include_store_inventory=True)
            assert result["current_sequence"]==1 and result["pending_recovery"] is False
            assert snapshots()==rollback
            state_path.write_bytes(raw_state)
            assert snapshots()==before
            assert generation_status(*args,clock=clock)["current_sequence"]==1
            assert not source.release.called and not source.read.called
            print("Verified historical original Tower inventory, unrelated review evidence rejection, seven inconsistent journal cases denied in both projections, coherent rollback retained; no status writes or remote source.")
if __name__ == "__main__":
    run(*(Path(value).resolve() for value in sys.argv[1:]))
