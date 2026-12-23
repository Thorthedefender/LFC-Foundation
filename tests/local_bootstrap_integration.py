"""Actual signed local baseline, committed session and repeat/foreign denial."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import subprocess
import shutil
import sys
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts")]
from bench_update.local_bootstrap import initialize_local, local_bootstrap_marker, require_no_local_bootstrap
from bench_update.cache import GitHubBenchCache
from bench_update.supervisor import BenchSupervisor
from bench_update.connected_runtime import ConnectedBenchRuntime
from bench_update.reports import BenchReportLog
from bench_update.persistent_runtime import PersistentDiagnosticRuntime
from connected_bench_supervisor import host_binding, watcher_lock
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.ecosystem.engine import TestHostRuntime
from lfc_foundation.values import decode_canonical, encode_canonical
from test_github_bench_release import Source
from test_ci_gate import POLICY, Reader


class Offline:
    def release(self):
        raise AssertionError("Local bootstrap must not query a remote source")
    def read(self,*args):
        raise AssertionError("Local bootstrap must not query a remote source")


def denied(call):
    try:
        call()
    except (ReleaseError, OSError, ValueError):
        return
    raise AssertionError("Local bootstrap accepted unexpected input")


def run(baseline, public_key):
    raw=public_key.read_bytes()
    digest=sha256((baseline/"manifest.json").read_bytes()).hexdigest()
    key_digest=sha256(raw).hexdigest()
    with TemporaryDirectory(prefix="lfc-local-bootstrap-") as td:
        root=Path(td)
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),
            "-out",str(cert),"-days","1","-subj","/CN=synthetic-local-bootstrap","-addext","subjectAltName=IP:127.0.0.1",
            "-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600)
        cache=GitHubBenchCache(root/"cache",Offline(),raw,"linux-x86_64-cpython312")
        host,runtime=root/"host",root/"runtime"
        def attempt(manifest=digest, trust=key_digest, source=baseline, target=host, diagnostic=runtime, c=cache):
            return initialize_local(c,source,manifest,trust,target,diagnostic,cert,key)
        denied(lambda:attempt(manifest="0"*64))
        denied(lambda:attempt(trust="0"*64))
        denied(lambda:attempt(target=cache.root))
        denied(lambda:attempt(diagnostic=host))
        denied(lambda:attempt(target=root/"nonexistent-parent"/"host"))
        existing=root/"existing";existing.mkdir(mode=0o700)
        marker=existing/"keep";marker.write_bytes(b"not synthetic")
        denied(lambda:attempt(target=existing))
        denied(lambda:attempt(diagnostic=existing))
        assert marker.read_bytes()==b"not synthetic"
        alias=root/"alias";alias.symlink_to(existing,target_is_directory=True)
        denied(lambda:attempt(target=alias))
        tampered=root/"tampered";tampered.mkdir(mode=0o700)
        for item in baseline.iterdir():
            if item.name!="manifest.ed25519" and item.is_file() and not item.is_symlink():
                shutil.copyfile(item,tampered/item.name)
        sig=(baseline/"manifest.ed25519").read_bytes()
        (tampered/"manifest.ed25519").write_bytes(bytes([sig[0]^1])+sig[1:])
        denied(lambda:attempt(source=tampered))
        assert not host.exists() and not runtime.exists()
        require_no_local_bootstrap(host)
        # Even a dangling symlink sentinel blocks initialization and ordinary use.
        symlink_host=root/"symlink-host"
        sentinel=local_bootstrap_marker(symlink_host)
        sentinel.symlink_to(root/"missing")
        denied(lambda:require_no_local_bootstrap(symlink_host))
        denied(lambda:attempt(target=symlink_host,diagnostic=root/"symlink-runtime"))
        assert sentinel.is_symlink() and not symlink_host.exists()
        # Sentinel is already durably published at the host mkdir boundary.
        collision_host,collision_runtime=root/"collision-host",root/"collision-runtime"
        mkdir=Path.mkdir
        def collision(path,*args,**kwargs):
            if path==collision_host:
                assert local_bootstrap_marker(collision_host).is_file()
                denied(lambda:require_no_local_bootstrap(collision_host))
                raise FileExistsError("Injected mkdir collision")
            return mkdir(path,*args,**kwargs)
        with patch.object(Path,"mkdir",collision):
            denied(lambda:attempt(target=collision_host,diagnostic=collision_runtime))
        assert not collision_host.exists() and not collision_runtime.exists()
        assert local_bootstrap_marker(collision_host).is_file()
        denied(lambda:require_no_local_bootstrap(collision_host))
        # Crash after mkdir, before writing any host binding or state.
        crash_host,crash_runtime=root/"crash-host",root/"crash-runtime"
        with patch("connected_bench_supervisor.watcher_lock",side_effect=KeyboardInterrupt):
            try:
                attempt(target=crash_host,diagnostic=crash_runtime)
            except KeyboardInterrupt:
                pass
            else:
                raise AssertionError("Expected initial crash")
        assert crash_host.is_dir() and not any(crash_host.iterdir()) and not crash_runtime.exists()
        assert local_bootstrap_marker(crash_host).is_file()
        denied(lambda:require_no_local_bootstrap(crash_host))
        alias_crash=root/"crash-alias";alias_crash.symlink_to(crash_host,target_is_directory=True)
        denied(lambda:require_no_local_bootstrap(alias_crash))
        denied(lambda:attempt(target=crash_host,diagnostic=crash_runtime))
        # Real ordinary CLI paths reject before creating paths, reading CI
        # policy or calling remote services; public supervisor methods deny too.
        def cli(target, *command):
            cmd=[sys.executable,"-E",str(ROOT/"scripts/connected_bench_supervisor.py"),
                 "--cache",str(cache.root),"--host-root",str(target),
                 "--trusted-key",str(public_key),"--trusted-key-sha256",key_digest,
                 "--host-platform",cache.host,*map(str,command)]
            return subprocess.run(cmd,cwd=ROOT,timeout=360,capture_output=True)
        for command in (("wake-plan",),
                        ("request-check","--request-id","00000000-0000-4000-8000-000000000001",
                         "--expected-manifest-sha256",digest),
                        ("session","--bind","127.0.0.1","--client","127.0.0.1","--output",root/"unused"),
                        ("watch","--runtime",crash_runtime,"--baseline",baseline,
                         "--cert",cert,"--key",key,"--ci-policy",root/"missing-policy",
                         "--ci-policy-sha256","0"*64,"--once")):
            reply=cli(crash_host,*command)
            assert reply.returncode==2 and b"configuration or readiness denied" in reply.stderr
        assert not any(crash_host.iterdir()) and not crash_runtime.exists()
        blocked=BenchSupervisor(cache,b"",None,crash_host,TestHostRuntime(),cert,key)
        denied(blocked.wake_plan)
        denied(lambda:blocked.request_check("00000000-0000-4000-8000-000000000001",digest))
        def session():
            with blocked.session_release():raise AssertionError("Incomplete bootstrap session admitted")
        denied(session)
        assert blocked.tick()==("manual-recovery-required",None)
        assert not (crash_host/"state.json").exists() and not crash_runtime.exists()
        # Failure before fresh setup completes must also leave the sentinel.
        setup_host,setup_runtime=root/"setup-host",root/"setup-runtime"
        with patch.object(ConnectedBenchRuntime,"setup_fresh",side_effect=ReleaseError("Injected setup failure")):
            denied(lambda:attempt(target=setup_host,diagnostic=setup_runtime))
        assert local_bootstrap_marker(setup_host).is_file()
        assert not (setup_host/"state.json").exists()
        denied(lambda:require_no_local_bootstrap(setup_host))
        # Real fresh migrations and signed staging, then activation fails.
        # HostUpdater performs verified rollback with no current release;
        # this does not authorize subsequent ordinary watch/session access.
        rollback_host,rollback_runtime=root/"rollback-host",root/"rollback-runtime"
        with patch.object(ConnectedBenchRuntime,"activate",side_effect=ReleaseError("Injected readiness failure")):
            result,status=attempt(target=rollback_host,diagnostic=rollback_runtime)
        assert result=="rollback-verified" and status["current"] is None
        assert status["journal_result"]=="rollback-verified" and local_bootstrap_marker(rollback_host).is_file()
        reports=[row[3] for row in BenchReportLog(cache.root/"reports")._records()]
        assert any(r["component"]=="host-updater" and r["result"]=="activation-error" for r in reports)
        assert any(r["component"]=="host-updater" and r["result"]=="rollback-verified" for r in reports)
        assert all(b"Injected" not in path.read_bytes() and str(root).encode() not in path.read_bytes()
                   for path in (cache.root/"reports").glob("*.json"))
        denied(lambda:require_no_local_bootstrap(rollback_host))
        denied(lambda:attempt(target=rollback_host,diagnostic=rollback_runtime))
        # A hostile environment proxy cannot receive mirror requests.
        old_proxy=os.environ.get("HTTPS_PROXY")
        os.environ["HTTPS_PROXY"]="http://127.0.0.1:1"
        try:
            result,status=attempt()
        finally:
            if old_proxy is None:os.environ.pop("HTTPS_PROXY",None)
            else:os.environ["HTTPS_PROXY"]=old_proxy
        assert result=="activated", (result,status)
        require_no_local_bootstrap(host)
        assert not local_bootstrap_marker(host).exists()
        assert status["current"] and status["journal_result"]=="activated"
        assert cache.state() is None and not any(cache.releases.iterdir())
        journal=(host/"state.json").read_bytes()
        denied(attempt)
        assert (host/"state.json").read_bytes()==journal
        binding=host_binding(cache,host,runtime=runtime,baseline=baseline)
        with watcher_lock(host):
            supervisor=BenchSupervisor(cache,b"",None,host,TestHostRuntime(),cert,key)
            with supervisor.session_release() as active:
                assert sha256((active/"manifest.json").read_bytes()).hexdigest()==digest
                denied(attempt)
            diagnostic=PersistentDiagnosticRuntime(runtime,cert,key,baseline,binding)
            assert not diagnostic.fresh
            reopened=ConnectedBenchRuntime(diagnostic,raw,cache.host)
            try:
                # Existing committed data can be started by normal watcher.
                reopened.activate(active)
                assert reopened.health(active)
                # A normal subsequent watch may stage the same publication,
                # but it still denies activation without signed CI evidence.
                manifest=decode_canonical((baseline/"manifest.json").read_bytes())
                names=["manifest.json","manifest.ed25519","compatibility.json",*[r["name"] for r in manifest["artifacts"]]]
                cache.source=Source({name:(baseline/name).read_bytes() for name in names})
                reader=Reader()
                normal=BenchSupervisor(cache,encode_canonical(POLICY),reader,host,reopened,cert,key)
                assert normal.tick()==("ci-denied",None)
                assert reader.calls==[] and reopened.health(active)
            finally:
                reopened.stop()
        assert (host/"state.json").read_bytes()==journal
        print("Local one-time signed bootstrap, no remote source access, exact committed session/reopen and repeat/path/key/digest denial plus durable crash/setup/initial rollback sentinel passed.")


if __name__=="__main__":
    run(*(Path(x).resolve() for x in sys.argv[1:]))
