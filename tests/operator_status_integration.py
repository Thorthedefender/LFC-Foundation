"""Exact signed connected-cohort status through real local bootstrap and denied wake."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts"), str(ROOT / "tests")]
from lfc_foundation.values import decode_canonical, encode_canonical, new_id
from bench_update.cache import GitHubBenchCache
from bench_update.connected_runtime import ConnectedBenchRuntime
from bench_update.local_bootstrap import initialize_local
from bench_update.persistent_runtime import PersistentDiagnosticRuntime
from bench_update.supervisor import BenchSupervisor
from connected_bench_supervisor import host_binding
from test_ci_gate import POLICY, Reader
from test_github_bench_release import Source
from local_bootstrap_integration import Offline


def run(baseline, public_file):
    public = public_file.read_bytes()
    digest = sha256((baseline / "manifest.json").read_bytes()).hexdigest()
    host_platform = "linux-x86_64-cpython312"
    with TemporaryDirectory(prefix="lfc-operator-status-") as td:
        root = Path(td)
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=synthetic-status",
            "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:TRUE"],
            check=True, capture_output=True, timeout=20)
        key.chmod(0o600)
        cache = GitHubBenchCache(root / "cache", Offline(), public, host_platform)
        host, runtime = root / "host", root / "runtime"
        result, _ = initialize_local(cache, baseline, digest, sha256(public).hexdigest(),
                                     host, runtime, cert, key)
        assert result == "activated", result
        cmd = [sys.executable, "-B", str(ROOT / "scripts/connected_bench_supervisor.py"),
               "--cache", str(cache.root), "--host-root", str(host),
               "--trusted-key", str(public_file), "--trusted-key-sha256", sha256(public).hexdigest(),
               "--host-platform", host_platform, "status"]
        def status():
            before = {p: p.read_bytes() for p in host.glob("*.json")}
            reply = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=30)
            assert reply.returncode == 0, reply.stderr
            value = decode_canonical(reply.stdout.rstrip(b"\n"))
            assert before == {p: p.read_bytes() for p in host.glob("*.json")}
            assert not value["journal"]["live_health_verified"]
            return value
        first = status()
        assert first["journal"]["journal_result"] == "activated"
        assert first["wake_history"] == []
        binding = host_binding(cache, host)
        diagnostic = PersistentDiagnosticRuntime(runtime, cert, key, baseline, binding)
        real = ConnectedBenchRuntime(diagnostic, public, host_platform)
        # Synthetic source exposes only exact signed release artifacts, deliberately
        # no CI evidence. No GitHub calls or workflow dispatch are possible.
        contents = {p.name: p.read_bytes() for p in baseline.iterdir()
                    if p.is_file() and p.name not in ("ci-evidence.json", "ci-evidence.ed25519")}
        cache.source = Source(contents)
        supervisor = BenchSupervisor(cache, encode_canonical(POLICY), Reader(), host, real, cert, key)
        try:
            request = new_id()
            supervisor.request_check(request, digest)
            assert status()["wake_history"][0]["status"] == "queued"
            outcome = supervisor.tick(wake_only=True)
            assert outcome == ("ci-denied", None), outcome
            after = status()
            assert first["journal"] == after["journal"]
            assert after["wake_history"][0]["request_id"] == request
            assert after["wake_history"][0]["status"] == "processed"
            assert after["wake_history"][0]["result"] == "ci-denied"
        finally:
            real.stop()
    print("Actual signed connected local baseline + verified terminal status + denied CI wake, no live health claim or status writes passed.")


if __name__ == "__main__":
    run(*(Path(p).resolve() for p in sys.argv[1:]))
