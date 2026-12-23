"""Actual signed local activation, denied CI wake, read-only status CLI."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lfc_foundation.ecosystem.engine import write_new
from lfc_foundation.ecosystem.fixture import FixtureRuntime
from lfc_foundation.values import decode_canonical, encode_canonical, new_id
from bench_update.cache import GitHubBenchCache
from bench_update.local_bootstrap import local_bootstrap_marker
from bench_update.operator_status import read_status
from bench_update.supervisor import BenchSupervisor
from bench_update.wake_mailbox import TTL
from connected_bench_supervisor import host_binding
from test_ci_gate import POLICY, Reader, proof
from test_github_bench_release import Source, release, NOW

HOST = "linux-x86_64-cpython312"


class OperatorStatusTests(TestCase):
    def test_bound_signed_activation_and_readonly_status(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            host, cache_dir, runtime_root = root / "host", root / "cache", root / "runtime"
            signer = Ed25519PrivateKey.generate()
            public = signer.public_key().public_bytes_raw()
            public_file = root / "public.bin"
            write_new(public_file, public)
            policy = encode_canonical(POLICY)
            now = [NOW]
            clock = lambda: now[0]
            def candidate(sequence):
                files = release(root, sequence, signer, host=HOST, expires=NOW + 3600)
                data, sig = proof(policy, files["manifest.json"], signer)
                return {**files, "ci-evidence.json": data, "ci-evidence.ed25519": sig}
            source = Source(candidate(1))
            cache = GitHubBenchCache(cache_dir, source, public, HOST, clock=clock)
            baseline = root / "baseline"; baseline.mkdir(mode=0o700)
            for name, raw in source.files.items():
                write_new(baseline / name, raw)
            binding = host_binding(cache, host, runtime=runtime_root, baseline=baseline)
            runtime = FixtureRuntime(runtime_root)
            # This actual TLS FixtureRuntime uses the same supervisor journal;
            # its synthetic runtime identity stands in for real diagnostic stores.
            write_new(runtime_root / "runtime-marker.json", encode_canonical({
                "schema_version": 1, "profile": "test", "host_binding_sha256": binding,
                "bootstrap_manifest_sha256": sha256(source.files["manifest.json"]).hexdigest(),
                "schemas": {name: "1" * 64 for name in ("staff", "reg", "website")}}))
            cert, private = root / "cert.pem", root / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
                "-keyout", str(private), "-out", str(cert), "-days", "1", "-subj", "/CN=synthetic-status",
                "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:TRUE"],
                check=True, capture_output=True, timeout=20)
            private.chmod(0o600)
            reader = Reader()
            supervisor = BenchSupervisor(cache, policy, reader, host, runtime, cert, private)
            cli_base = [sys.executable, "-B", str(ROOT / "scripts/connected_bench_supervisor.py")]
            def cli(target=host, cache_path=cache_dir, digest=sha256(public).hexdigest(), platform=HOST):
                return subprocess.run([*cli_base, "--cache", str(cache_path), "--host-root", str(target),
                    "--trusted-key", str(public_file), "--trusted-key-sha256", digest, "--host-platform", platform,
                    "status"], capture_output=True, timeout=30)
            def files():
                # Durable roots, not live heartbeat from synthetic fixture.
                return {str(p): p.read_bytes() for d in (host, cache_dir)
                    for p in d.rglob("*") if p.is_file() and not p.is_symlink()}
            def inspect(*, actual_cli=False):
                before, count, calls = files(), source.downloads, list(reader.calls)
                with patch.object(runtime, "activate", side_effect=AssertionError("status activation")), \
                     patch.object(runtime, "health", side_effect=AssertionError("live health query")), \
                     patch.object(source, "release", side_effect=AssertionError("status remote query")):
                    value = read_status(host, cache_dir, public, HOST, clock=clock)
                if actual_cli:
                    reply = cli()
                    self.assertEqual(reply.returncode, 0, reply.stderr)
                    returned = decode_canonical(reply.stdout.rstrip(b"\n"))
                    self.assertEqual(returned["journal"], value["journal"])
                    self.assertEqual([r["status"] for r in returned["wake_history"]],
                                     [r["status"] for r in value["wake_history"]])
                self.assertEqual(files(), before)
                self.assertEqual(source.downloads, count)
                self.assertEqual(reader.calls, calls)
                self.assertFalse(value["journal"]["live_health_verified"])
                encoded = encode_canonical(value)
                for private_value in (str(root).encode(), binding.encode(), public.hex().encode(),
                                      b"runtime_root", b"continuity", b"trusted_key_sha256"):
                    self.assertNotIn(private_value, encoded)
                return value
            try:
                # Before any committed journal, status denies without making one.
                self.assertEqual(cli().returncode, 2)
                self.assertFalse((host / "state.json").exists())
                self.assertEqual(supervisor.tick()[0], "activated")
                first = inspect(actual_cli=True)
                self.assertEqual(first["journal"]["current"]["sequence"], 1)
                self.assertEqual(first["wake_history"], [])
                self.assertFalse((host / "wake-request.json").exists())
                plan = supervisor.wake_plan()
                request = new_id()
                supervisor.request_check(request, plan["manifest_sha256"])
                queued = inspect(actual_cli=True)["wake_history"][0]
                self.assertEqual(queued["status"], "queued")
                self.assertFalse(queued["queued_expired"])
                self.assertFalse(queued["queued_clock_regressed"])
                now[0] -= 1
                self.assertTrue(inspect()["wake_history"][0]["queued_clock_regressed"])
                now[0] += 1
                now[0] += TTL
                expired = inspect()["wake_history"][0]
                self.assertEqual(expired["status"], "queued")
                self.assertTrue(expired["queued_expired"])
                # Ordinary mailbox reconciliation, not status, expires it.
                self.assertIsNone(supervisor.mailbox.pending())
                self.assertEqual(inspect()["wake_history"][0]["status"], "expired")
                request = new_id()
                supervisor.request_check(request, plan["manifest_sha256"])
                source.files = candidate(2)
                reader.results["jobs"][1]["conclusion"] = "failure"
                self.assertEqual(supervisor.tick(wake_only=True), ("ci-denied", None))
                denied = inspect(actual_cli=True)
                self.assertEqual(denied["journal"], first["journal"])
                self.assertEqual(denied["wake_history"][-1]["request_id"], request)
                self.assertEqual(denied["wake_history"][-1]["status"], "processed")
                self.assertEqual(denied["wake_history"][-1]["result"], "ci-denied")
                # Pending and blocked are status values, not readiness claims.
                reader.results["jobs"][1]["conclusion"] = "success"
                with patch.object(runtime, "activate", side_effect=KeyboardInterrupt):
                    with self.assertRaises(KeyboardInterrupt):
                        supervisor.tick()
                pending = inspect(actual_cli=True)
                self.assertEqual(pending["journal"]["pending"]["sequence"], 2)
                self.assertEqual(pending["journal"]["highwater"], 2)
                self.assertEqual(pending["journal"]["journal_result"], "activating")
                with patch.object(runtime, "continuity", return_value=False):
                    self.assertEqual(supervisor.tick()[0], "manual-recovery-required")
                blocked = inspect(actual_cli=True)
                self.assertTrue(blocked["journal"]["blocked"])
                self.assertIsNone(blocked["journal"]["pending"])
                # Busy journal or wake lock never becomes a misleading snapshot.
                with supervisor.journal().locked() as locked:
                    self.assertTrue(locked)
                    self.assertEqual(cli().returncode, 2)
                with supervisor.mailbox._lock():
                    self.assertEqual(cli().returncode, 2)
                # Missing and foreign roots and incomplete bootstrap never adopt.
                missing = root / "missing"
                self.assertEqual(cli(target=missing).returncode, 2)
                self.assertEqual(cli(cache_path=missing).returncode, 2)
                self.assertFalse(missing.exists())
                self.assertEqual(cli(digest="0" * 64).returncode, 2)
                self.assertEqual(cli(platform="linux-armv7-cpython313").returncode, 2)
                alias = root / "alias"; alias.symlink_to(host, target_is_directory=True)
                self.assertEqual(cli(target=alias).returncode, 2)
                marker = local_bootstrap_marker(host); write_new(marker, b"incomplete")
                self.assertEqual(cli().returncode, 2)
                self.assertEqual(marker.read_bytes(), b"incomplete"); marker.unlink()
                # Malformed journal, binding, wake and signed artifact tamper.
                journal = host / "state.json"
                wake = host / "wake-request.json"
                manifest = next((host / "releases").glob("r-0000000001-*/manifest.ed25519"))
                for path in (journal, wake, host / "host-binding.json", runtime_root / "runtime-marker.json", manifest):
                    original = path.read_bytes()
                    path.write_bytes(b"malformed")
                    reply = cli()
                    self.assertEqual(reply.returncode, 2)
                    self.assertEqual(reply.stdout, b"")
                    self.assertNotIn(str(root).encode(), reply.stderr)
                    self.assertEqual(path.read_bytes(), b"malformed")
                    path.write_bytes(original)
                wake_lock = host / "wake-request.lock"; wake_lock.unlink()
                self.assertEqual(cli().returncode, 2)
                self.assertFalse(wake_lock.exists())
            finally:
                runtime.stop()
