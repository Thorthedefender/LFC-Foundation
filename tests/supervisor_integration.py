"""Actual signed local connected test cohort, durable reopen and session lease."""
from datetime import datetime,timezone,timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess,sys
import os,time
from contextlib import ExitStack
from zipfile import ZipFile
from argparse import Namespace

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lfc_foundation.ecosystem.manifest import (MAX_MANIFEST,verify_release,verify_artifacts,
    verify_compatibility,sign_release,ReleaseError)
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import decode_canonical,encode_canonical,new_id,format_timestamp
from lfc_foundation.security import SecretValue
from bench_update.cache import GitHubBenchCache,CHANNEL
from bench_update.connected_runtime import ConnectedBenchRuntime
from bench_update.persistent_runtime import PersistentDiagnosticRuntime
from bench_update.supervisor import BenchSupervisor
from connected_bench_supervisor import session_arguments,watcher_lock,host_binding,supervised_status_enabled,supervised_wake_enabled
from native_bench.supervised_status import sealed_status_context,status_reader,sealed_wake_context
from native_bench.supervised_wake import wake_control
from bench_update.connected_runtime import connected_arguments
from bench_update.reviewed_adapter import child_trust_args,SELECTOR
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


def run(cohort,public_key,*,input_host="linux-x86_64-cpython312"):
    if input_host not in ("linux-x86_64-cpython312","linux-armv7-cpython313"):
        raise ValueError("Unsupported exact test input host")
    for selector in ("legacy","round2","round2-identity","round2-level0","round2-attendance","round2-wake","round2-department","round2-role","round3-pairing",SELECTOR):
        assert not supervised_status_enabled(["--cohort",selector])
        assert supervised_status_enabled(["--cohort",selector,"--owner-bind-ipv6","fd12::10"])==(selector in ("round2-level0","round2-attendance","round2-wake","round2-department","round2-role","round3-pairing",SELECTOR))
        assert not supervised_wake_enabled(["--cohort",selector])
        assert supervised_wake_enabled(["--cohort",selector,"--owner-bind-ipv6","fd12::10"])==(selector in ("round2-wake","round2-department","round2-role","round3-pairing",SELECTOR))
    host="linux-x86_64-cpython312"
    data=verify_release(read_artifact(cohort,"manifest.json",MAX_MANIFEST),read_artifact(cohort,"manifest.ed25519",64),
        read_artifact(public_key.parent,public_key.name,32),channel=CHANNEL,host_platform=input_host)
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
            manifest={**data,"host_platform":host,"key_id":sha256(public).hexdigest(),"sequence":seq,"release_id":new_id(),"approval_id":new_id(),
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
        def supervised_probe(supervisor,*,wake=False):
            with supervisor.session_release(inherit_lock=True) as (active,lease):
                _,args=connected_arguments(active)
                args=child_trust_args(args,public,host)
                if args[1] not in ("round2-level0","round2-attendance","round2-wake","round2-department","round2-role","round3-pairing",SELECTOR):return
                wake=wake and args[1] in ("round2-wake","round2-department","round2-role","round3-pairing",SELECTOR)
                digest=host_binding(cache,root/"host")
                journal=root/"host"/"state.json";before=journal.read_bytes()
                lane_paths={lane:Path(args[args.index("--"+option)+1]) for lane,option in (
                    ("staff-service","staff"),("registration-service","reg"),("website-service","website"),("owner-service","owner-service"))}
                for changed in ("binding","key","lease","provider","release","map"):
                    actual_key=bytes(32) if changed=="key" else public
                    actual_binding="0"*64 if changed=="binding" else digest
                    actual_lease=0 if changed=="lease" else lease
                    with sealed_status_context(root/"host",actual_key,host,actual_binding,active,actual_lease) as wrong:
                        paths={} if changed=="map" else dict(lane_paths)
                        if changed=="provider":paths["staff-service"]=lane_paths["registration-service"]
                        try:status_reader(os.dup(wrong),baseline if changed=="release" else active,paths);raise AssertionError("Invalid local status context accepted")
                        except (OSError,ValueError):pass
                assert journal.read_bytes()==before
                with ExitStack() as context:
                    fd=context.enter_context(sealed_status_context(root/"host",public,host,digest,active,lease))
                    cmd=[sys.executable,"-E",str(ROOT/"scripts/account_bench.py"),*args,"--supervisor-status-fd",str(fd)]
                    inherited=[fd,lease]
                    if wake:
                        # A read-only status context must never authorize queue;
                        # the separate sealed purpose is also not a status descriptor.
                        try:wake_control(os.dup(fd),active,lane_paths);raise AssertionError("Status context acquired wake authority")
                        except (ValueError,OSError):pass
                        for changed in ("binding","key","lease","provider","release","map"):
                            actual_key=bytes(32) if changed=="key" else public
                            actual_binding="0"*64 if changed=="binding" else digest
                            actual_lease=0 if changed=="lease" else lease
                            with sealed_wake_context(root/"host",actual_key,host,actual_binding,active,actual_lease) as wrong:
                                paths={} if changed=="map" else dict(lane_paths)
                                if changed=="provider":paths["staff-service"]=lane_paths["registration-service"]
                                try:wake_control(os.dup(wrong),baseline if changed=="release" else active,paths);raise AssertionError("Invalid local wake context accepted")
                                except (ValueError,OSError):pass
                        # A valid adapter cannot outlive its inherited lease descriptor.
                        local_lease=os.dup(lease)
                        try:
                            with sealed_wake_context(root/"host",public,host,digest,active,local_lease) as local_fd:
                                adapter,ledger=wake_control(os.dup(local_fd),active,lane_paths)
                                assert adapter.review()==supervisor.wake_plan()
                                assert ledger==root/"host"/"owner-wake-ledger" and not ledger.exists()
                        finally:os.close(local_lease)
                        try:adapter.review();raise AssertionError("Closed wake lease admitted")
                        except (ValueError,OSError):pass
                        assert not (root/"host"/"wake-request.json").exists()
                        wake_fd=context.enter_context(sealed_wake_context(root/"host",public,host,digest,active,lease))
                        try:status_reader(os.dup(wake_fd),active,lane_paths);raise AssertionError("Wake context accepted as status authority")
                        except (ValueError,OSError):pass
                        cmd.extend(("--supervisor-wake-fd",str(wake_fd)));inherited.append(wake_fd)
                    downloads=src.downloads
                    run=subprocess.run(cmd,cwd=ROOT/"scripts",pass_fds=tuple(inherited),timeout=180,capture_output=True,text=True)
                    if run.returncode:raise AssertionError(run.stdout+run.stderr)
                    assert "Both exact bound owner clients read current committed" in run.stdout
                    if wake:
                        assert "Actual bound owner supervised wake review/queue" in run.stdout
                        assert supervisor.mailbox.pending()["manifest_sha256"]==supervisor.wake_plan()["manifest_sha256"]
                        assert (root/"host"/"owner-wake-ledger"/"owner-bench-check.sqlite3").is_file()
                        assert supervisor.tick(wake_only=True)==("session-active",None) and src.downloads==downloads
                assert journal.read_bytes()==before
                assert supervisor.tick()==("session-active",None)
        r=runtime();s=BenchSupervisor(cache,policy,Reader(),root/"host",r,cert,key)
        try:
            first_result=s.tick();assert first_result[0]=="activated",first_result[0]
            supervised_probe(s,wake=True)
            wake_ledger=root/"host"/"owner-wake-ledger"/"owner-bench-check.sqlite3"
            wake_ledger_hash=sha256(wake_ledger.read_bytes()).hexdigest() if wake_ledger.is_file() else None
            try:host_binding(cache,root/"host",runtime=root/"wrong-runtime",baseline=baseline);raise AssertionError("Wrong runtime accepted")
            except ReleaseError:pass
            assert not (root/"wrong-runtime").exists()
            state=r.diagnostic._state()
            backup_key=r.diagnostic.secret.reveal_bytes()
            with s.session_release() as active:
                assert active.name.startswith("r-0000000001")
                arguments=Namespace(owner_bind_ipv6=None,owner_inventory=None,tiles=True,promotion_baseline=None,promotion_baseline_key=None,promotion_candidate=None,promotion_candidate_key=None,owner_candidate_inventory=None,bind="127.0.0.1",client=["127.0.0.1"],output=root/"unused-export",lifetime=60)
                cmd=session_arguments(active,arguments,public_key=public,host_platform=host)
                assert "--self-test" not in cmd and "--owner-service" not in cmd and "--tiles" in cmd
                arguments.owner_bind_ipv6="fd12::10"
                try:session_arguments(active,arguments,public_key=public,host_platform=host);raise AssertionError("Incomplete Master config accepted")
                except ReleaseError:pass
                src.files=candidate(2);downloads=src.downloads
                # Actual separate local CLI process, same pinned host/cache/ABI,
                # while the bounded synthetic session owns its exclusive lease.
                public_file=root/"wake-public.bin";public_file.write_bytes(public)
                cmd=[sys.executable,"-E",str(ROOT/"scripts/connected_bench_supervisor.py"),
                     "--cache",str(root/"cache"),"--host-root",str(root/"host"),
                     "--trusted-key",str(public_file),"--trusted-key-sha256",sha256(public).hexdigest(),
                     "--host-platform",host]
                def local_command(*args):
                    return subprocess.run([*cmd,*args],cwd=ROOT,timeout=30,capture_output=True)
                reply=local_command("wake-plan")
                assert reply.returncode==0,reply.stderr
                plan=decode_canonical(reply.stdout.rstrip(b"\n"))
                existing=s.mailbox.pending()
                request_id=existing["request_id"] if existing is not None else new_id()
                assert plan==s.wake_plan()
                bad=local_command("request-check","--request-id",new_id(),"--expected-manifest-sha256","0"*64)
                assert bad.returncode==2 and s.mailbox.pending()==existing
                reply=local_command("request-check","--request-id",request_id,"--expected-manifest-sha256",plan["manifest_sha256"])
                assert reply.returncode==0,reply.stderr
                queued=decode_canonical(reply.stdout.rstrip(b"\n"))
                assert queued["status"]=="queued" and s.request_check(request_id,plan["manifest_sha256"])==queued
                assert s.tick(wake_only=True)==("session-active",None) and src.downloads==downloads
                try:
                    with s.session_release():raise AssertionError("Concurrent independent session admitted")
                except ReleaseError:pass
            with s.session_release(inherit_lock=True) as (_,fd):
                child=subprocess.Popen([sys.executable,"-c","import time;time.sleep(15)"],pass_fds=(fd,))
            try:assert s.tick()==("session-active",None)
            finally:child.terminate();child.wait(timeout=3)
            wake_result=s.tick(wake_only=True);assert wake_result[0]=="activated",wake_result[0]
            assert s.mailbox.pending() is None
            downloaded=src.downloads
            assert s.tick(wake_only=True)==("wake-not-current",None) and src.downloads==downloaded
            assert r.continuity(state)
        finally:r.stop()
        # Recreate the supervisor in the same protected owned root, restore only
        # committed exact release and confirm no schema/data migration occurred.
        r=runtime();s=BenchSupervisor(cache,policy,Reader(),root/"host",r,cert,key)
        try:
            assert r.diagnostic.secret.reveal_bytes()==backup_key and r.continuity(state)
            assert s.tick()[0]=="current"
            supervised_probe(s)
            if wake_ledger_hash is not None:
                assert sha256(wake_ledger.read_bytes()).hexdigest()==wake_ledger_hash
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
            result,status=s.tick();assert result=="rollback-verified" and status["current"]["sequence"]==2,result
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

if __name__=="__main__":
    from argparse import ArgumentParser
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("cohort",type=Path);parser.add_argument("public_key",type=Path)
    parser.add_argument("--input-host",choices=("linux-x86_64-cpython312","linux-armv7-cpython313"),default="linux-x86_64-cpython312")
    args=parser.parse_args()
    run(args.cohort.resolve(),args.public_key.resolve(),input_host=args.input_host)
