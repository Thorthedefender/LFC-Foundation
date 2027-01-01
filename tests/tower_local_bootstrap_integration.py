"""Actual signed synthetic Tower bootstrap using an isolated fixture root.

No real Tower paths, no external source calls, no CI or deployment.
"""
from contextlib import contextmanager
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

def run(baseline, public_path):
    public = public_path.read_bytes()
    manifest_sha = sha256((baseline / "manifest.json").read_bytes()).hexdigest()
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
            cache = GitHubBenchCache(root / "cache", source, public, TOWER_HOST)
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
            print("Actual signed synthetic Tower bootstrap passed; fixed reserved-root guard, local-only mirror, committed sequence 1, no remote source.")
if __name__ == "__main__":
    run(*(Path(value).resolve() for value in sys.argv[1:]))
