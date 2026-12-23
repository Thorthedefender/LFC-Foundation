"""Actual signed local connected test cohort, durable reopen and session lease."""
from datetime import datetime,timezone,timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess,sys
import os,time
from zipfile import ZipFile
from argparse import Namespace

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lfc_foundation.ecosystem.manifest import (MAX_MANIFEST,verify_release,verify_artifacts,
    verify_compatibility,sign_release,ReleaseError)
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import encode_canonical,new_id,format_timestamp
from lfc_foundation.security import SecretValue
from bench_update.cache import GitHubBenchCache,CHANNEL
from bench_update.connected_runtime import ConnectedBenchRuntime
from bench_update.persistent_runtime import PersistentDiagnosticRuntime
from bench_update.supervisor import BenchSupervisor
from connected_bench_supervisor import session_arguments,watcher_lock,host_binding
from bench_update.github_source import SourceError


def parent_death_probe(root):
    artifact=root/"synthetic-child.pyz";marker=root/"child.pid"
    with ZipFile(artifact,"w") as z:
        z.writestr("__main__.py","import os,time,sys\nfrom pathlib import Path\nPath(sys.argv[1]).write_text(str(os.getpid()))\ntime.sleep(30)\n")
    launcher=ROOT/"scripts/bench_update/diagnostic_child.py"
    parent="""import os,subprocess,sys,time\nfrom pathlib import Path\np=subprocess.Popen([sys.executable,sys.argv[1],str(os.getpid()),sys.argv[2],sys.argv[3]])\nfor _ in range(60):\n    if Path(sys.argv[3]).is_file():break\n    time.sleep(.05)\nelse:raise SystemExit(2)\nos._exit(0)\n"""
    subprocess.run([sys.executable,"-c",parent,str(launcher),str(artifact),str(marker)],check=True,timeout=7)
    pid=int(marker.read_text());proc=Path(f"/proc/{pid}/stat")
    for _ in range(60):
        if not proc.exists():return
        try:
            if proc.read_text().split(") ",1)[1].startswith("Z"):return
        except FileNotFoundError:return
        time.sleep(.05)
    raise AssertionError("Diagnostic child survived parent death")
from test_github_bench_release import Source
from test_ci_gate import POLICY,Reader,proof


def run(cohort,public_key):
    host="linux-x86_64-cpython312"
    data=verify_release(read_artifact(cohort,"manifest.json",MAX_MANIFEST),read_artifact(cohort,"manifest.ed25519",64),
        read_artifact(public_key.parent,public_key.name,32),channel=CHANNEL,host_platform=host)
    verify_artifacts(cohort,data);verify_compatibility(read_artifact(cohort,"compatibility.json",MAX_MANIFEST),data)
    with TemporaryDirectory(prefix="lfc-supervised-") as td:
        root=Path(td);cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),
            "-out",str(cert),"-days","1","-subj","/CN=synthetic-supervisor","-addext","subjectAltName=IP:127.0.0.1",
            "-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20);key.chmod(0o600)
        signer=Ed25519PrivateKey.generate();public=signer.public_key().public_bytes_raw()
        policy=encode_canonical(POLICY)
        def candidate(seq):
            now=datetime.now(timezone.utc).replace(microsecond=0)
            manifest={**data,"key_id":sha256(public).hexdigest(),"sequence":seq,"release_id":new_id(),"approval_id":new_id(),
                "created_at":format_timestamp(now),"expires_at":format_timestamp(now+timedelta(minutes=30))}
            raw=encode_canonical(manifest)
            files={row["name"]:read_artifact(cohort,row["name"],row["size"]) for row in data["artifacts"]}
            files.update({"manifest.json":raw,"manifest.ed25519":sign_release(raw,SecretValue(signer.private_bytes_raw()),profile="test"),
                "compatibility.json":read_artifact(cohort,"compatibility.json",MAX_MANIFEST)})
            ci,sig=proof(policy,raw,signer);files.update({"ci-evidence.json":ci,"ci-evidence.ed25519":sig})
            return files
        src=Source(candidate(1));cache=GitHubBenchCache(root/"cache",src,public,host)
        baseline=root/"baseline";baseline.mkdir(mode=0o700)
        for name,raw in src.files.items():(baseline/name).write_bytes(raw)
        cache._verified(baseline)
        def runtime():
            binding=host_binding(cache,root/"host",runtime=root/"runtime",baseline=baseline)
            d=PersistentDiagnosticRuntime(root/"runtime",cert,key,baseline,binding)
            r=ConnectedBenchRuntime(d,public,host)
            if d.fresh:r.setup_fresh(baseline)
            return r
        r=runtime();s=BenchSupervisor(cache,policy,Reader(),root/"host",r,cert,key)
        try:
            assert s.tick()[0]=="activated"
            try:host_binding(cache,root/"host",runtime=root/"wrong-runtime",baseline=baseline);raise AssertionError("Wrong runtime accepted")
            except ReleaseError:pass
            assert not (root/"wrong-runtime").exists()
            state=r.diagnostic._state()
            backup_key=r.diagnostic.secret.reveal_bytes()
            with s.session_release() as active:
                assert active.name.startswith("r-0000000001")
                arguments=Namespace(owner_bind_ipv6=None,owner_inventory=None,tiles=True,promotion_baseline=None,promotion_baseline_key=None,promotion_candidate=None,promotion_candidate_key=None,owner_candidate_inventory=None,bind="127.0.0.1",client=["127.0.0.1"],output=root/"unused-export",lifetime=60)
                cmd=session_arguments(active,arguments)
                assert "--self-test" not in cmd and "--owner-service" not in cmd and "--tiles" in cmd
                arguments.owner_bind_ipv6="fd12::10"
                try:session_arguments(active,arguments);raise AssertionError("Incomplete Master config accepted")
                except ReleaseError:pass
                src.files=candidate(2);downloads=src.downloads
                assert s.tick()==("session-active",None) and src.downloads==downloads
                try:
                    with s.session_release():raise AssertionError("Concurrent independent session admitted")
                except ReleaseError:pass
            with s.session_release(inherit_lock=True) as (_,fd):
                child=subprocess.Popen([sys.executable,"-c","import time;time.sleep(15)"],pass_fds=(fd,))
            try:assert s.tick()==("session-active",None)
            finally:child.terminate();child.wait(timeout=3)
            assert s.tick()[0]=="activated"
            assert r.continuity(state)
        finally:r.stop()
        # Recreate the supervisor in the same protected owned root, restore only
        # committed exact release and confirm no schema/data migration occurred.
        r=runtime();s=BenchSupervisor(cache,policy,Reader(),root/"host",r,cert,key)
        try:
            assert r.diagnostic.secret.reveal_bytes()==backup_key and r.continuity(state)
            assert s.tick()[0]=="current"
            with s.session_release() as active:assert active.name.startswith("r-0000000002")
            assert r.continuity(state)
            with watcher_lock(root/"host"):
                try:
                    with watcher_lock(root/"host"):raise AssertionError("Concurrent watcher admitted")
                except ReleaseError:pass
            src.files=candidate(3)
            def interrupted(path):raise KeyboardInterrupt
            r.activate=interrupted
            try:s.tick();raise AssertionError("Expected interrupted activation")
            except KeyboardInterrupt:pass
        finally:r.stop()
        # Recovery must precede external release access even after process restart.
        r=runtime();s=BenchSupervisor(cache,policy,Reader(),root/"host",r,cert,key)
        def offline():raise SourceError("network unavailable")
        src.release=offline
        try:
            result,status=s.tick();assert result=="rollback-verified" and status["current"]["sequence"]==2
            assert r.continuity(state)
            print("Actual local supervisor activation, session and watcher exclusion, automatic next sequence, durable restart continuity, and offline interrupted rollback passed.")
        finally:r.stop()
        # A zero-length existing DB must not be silently claimed or recreated.
        db=root/"runtime/staff/staff.sqlite3";saved=db.with_suffix(".saved");db.rename(saved);db.touch(mode=0o600)
        try:
            try:runtime();raise AssertionError("Truncated database accepted")
            except ReleaseError:assert db.stat().st_size==0
        finally:db.unlink();saved.rename(db)
        parent_death_probe(root)

if __name__=="__main__":run(*(Path(p).resolve() for p in sys.argv[1:]))
