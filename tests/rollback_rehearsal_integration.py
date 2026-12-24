"""Actual signed selected TEST successor rollback rehearsal, no real CI or network publication."""
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from hashlib import sha256
from subprocess import run
import json, os, pty, sqlite3, subprocess, sys
from select import select
from time import monotonic

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"src"), str(ROOT/"scripts"), str(ROOT/"tests")]
from credential_generation_activation_integration import CredentialScenario
from generation_activation_integration import files, manifest_at, state_at
from provision_test_signing import provision_test_signing
from ecosystem_release import assemble
from bench_update.cache import CHANNEL
from bench_update.ci_evidence import prepare, sign, digest
from bench_update.rollback_rehearsal import PLAN, CONSUMED, arm, status as rehearsal_status
from bench_update.reports import BenchReportLog
from connected_bench_supervisor import watcher_lock
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.values import encode_canonical
from stable_test_signing_supervisor_integration import HOST
from test_ci_gate import Reader, POLICY


def denied(fn):
    try:
        fn()
    except (OSError, ValueError, ReleaseError):
        return
    raise AssertionError("Invalid rehearsal accepted")


def witness(old, anchor, current):
    with TemporaryDirectory(prefix="lfc-rollback-rehearsal-", dir="/tmp") as td:
        root=Path(td); keys=root/"keys"; pins=provision_test_signing(keys,confirm_test_only=True)
        public=keys/"release-ed25519.pub"; key=keys/"release-ed25519.seed"
        opts=dict(test_ed25519_key=key,test_ed25519_public_sha256=pins["ed25519_public_sha256"],
                  test_p256_key=keys/"native-p256.scalar",test_p256_public_sha256=pins["p256_public_sha256"])
        releases=[root/f"sequence-{i}" for i in range(1,6)]
        for sequence,recipe,target in zip(range(1,6),(old,anchor,current,current,current),releases):
            assemble(recipe,target,CHANNEL,HOST,sequence,**opts)
        first,second,third,fourth,fifth=releases
        policy=encode_canonical(POLICY)
        def approved(candidate):
            manifest=manifest_at(candidate);review=root/("review-"+candidate.name);signed=root/("approved-"+candidate.name)
            common=(candidate,HOST,public.read_bytes(),pins["ed25519_public_sha256"],policy,digest(policy),manifest,manifest,True)
            raw=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),review)
            sign(*common,review,digest(raw),key,Reader(),signed)
            return {**files(candidate),**files(signed)}
        a,c,fault,next_good=(approved(x) for x in (second,third,fourth,fifth))
        cert,tls_key=root/"cert.pem",root/"tls-key.pem"
        run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(tls_key),"-out",str(cert),
             "-days","1","-subj","/CN=synthetic-rollback-rehearsal","-addext","subjectAltName=IP:127.0.0.1",
             "-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        tls_key.chmod(0o600)
        s=CredentialScenario(root/"bench",first,second,public,cert,tls_key,a)
        with watcher_lock(s.host):
            runtime, supervisor=s.build(s.evidence)
            try:
                assert supervisor.tick()[0]=="activated"
                s.source.files=c;assert supervisor.tick()[0]=="activated"
                assert state_at(s.host)["current"].startswith("r-0000000003-")
                assert runtime.diagnostic.active.root==s.generation
                # Legitimate existing selected-generation write; rollback must retain it.
                with closing(sqlite3.connect(s.generation/"staff"/"staff.sqlite3")) as db:
                    db.execute("UPDATE organizations SET name=? WHERE id=?",("Synthetic rehearsal preserved",s.org));db.commit()
                wanted=runtime.diagnostic.active._state()
            finally:runtime.stop()
        before=(s.host/"state.json").read_bytes()
        actual_previous=manifest_at(third);target=manifest_at(fourth)
        options=(s.host,s.cache.root,s.cache.key,HOST)
        denied(lambda:arm(*options,actual_previous,target))
        denied(lambda:arm(*options,"0"*64,target,confirm_test=True))
        denied(lambda:arm(*options,actual_previous,actual_previous,confirm_test=True))
        assert not (s.host/PLAN).exists()
        assert rehearsal_status(*options)["status"]=="not-armed"
        # Real local operator profile/PTY path (not browser, API or remote request).
        policy_path=root/"policy.json";policy_path.write_bytes(policy);policy_path.chmod(0o600)
        profile=s.root/"profile.json"
        profile.write_text(json.dumps({"schema_version":1,"profile":"test","host_platform":HOST,"bench_root":str(s.root),
            "baseline":str(first),"baseline_manifest_sha256":s.first_sha,"trusted_key":str(public),"trusted_key_sha256":digest(public.read_bytes()),
            "tls_cert":str(cert),"tls_key":str(tls_key),"ci_policy":str(policy_path),"ci_policy_sha256":digest(policy),
            "migration_evidence_sha256":s.evidence,"session":{"bind":"192.168.1.100","clients":["192.168.1.101"],
            "lifetime":900,"owner_bind_ipv6":None,"owner_inventory":None,"promotion":None}}));profile.chmod(0o600)
        cmd=[sys.executable,"-E",str(ROOT/"scripts/operator/benchctl.py"),"--profile",str(profile),"arm-rollback-rehearsal",
             "--expected-current-manifest-sha256",actual_previous,"--expected-candidate-manifest-sha256",target,"--confirm-test-rollback-rehearsal"]
        nonlocal_attempt=run(cmd,capture_output=True,text=True,timeout=20)
        assert nonlocal_attempt.returncode==2 and not (s.host/PLAN).exists()
        master,slave=pty.openpty()
        try:
            proc=subprocess.Popen(cmd,stdin=slave,stdout=slave,stderr=slave);os.close(slave);slave=None
            chunks=[];deadline=monotonic()+20
            while monotonic()<deadline:
                if not select([master],[],[],max(0,deadline-monotonic()))[0]:break
                try:data=os.read(master,4096)
                except OSError:break
                if not data:break
                chunks.append(data)
            assert proc.wait(timeout=20)==0,b"".join(chunks)
            assert b'armed-one-shot' in b"".join(chunks)
        finally:
            if slave is not None:os.close(slave)
            os.close(master)
        assert (s.host/"state.json").read_bytes()==before and not (s.host/CONSUMED).exists()
        denied(lambda:arm(*options,actual_previous,target,confirm_test=True))
        assert rehearsal_status(*options)["status"]=="armed-one-shot"
        assert rehearsal_status(*options,clock=lambda:0)["status"]=="expired"
        # Restart the ordinary watcher with the local plan. A real signed
        # candidate denied by CI must not consume the rehearsal or highwater.
        with watcher_lock(s.host):
            reader=Reader();runtime,supervisor=s.build(s.evidence,reader)
            try:
                s.source.files=fault
                reader.results["jobs"][1]["conclusion"]="failure"
                assert supervisor.tick()[0]=="ci-denied"
                assert not (s.host/CONSUMED).exists() and (s.host/"state.json").read_bytes()==before
                reader.results["jobs"][1]["conclusion"]="success"
                outcome,report=supervisor.tick()
                assert outcome=="rollback-verified" and report["current"]["sequence"]==3,(outcome,report)
                assert state_at(s.host)["highwater"]==4 and not state_at(s.host)["blocked"]
                assert runtime.diagnostic.active.root==s.generation and runtime.diagnostic.active.continuity(wanted)
                s.assert_original()
                assert (s.host/CONSUMED).exists()
                proof=rehearsal_status(*options)
                assert proof["status"]=="consumed" and proof["journal_last_result"]=="rollback-verified"
                log=BenchReportLog(s.cache.root/"reports")
                faults=[r for _,_,_,r in log._records() if r["result"]=="test-rehearsal-health-failure"]
                assert len(faults)==1 and faults[0]["release"]["sequence"]==4
                assert supervisor.tick()[0]=="replay-denied"
                s.source.files=next_good
                assert supervisor.tick()[0]=="activated"
                assert state_at(s.host)["current"].startswith("r-0000000005-")
                assert runtime.diagnostic.active.continuity(wanted)
                s.assert_original()
                assert len([r for _,_,_,r in log._records() if r["result"]=="test-rehearsal-health-failure"])==1
            finally:runtime.stop()
        print("PASS: actual approved-CI TEST candidate post-health one-shot rollback, selected DB continuity, original preserved, replay denied and fresh sequence succeeds.",flush=True)


if __name__=="__main__":
    if len(sys.argv)!=4:raise SystemExit("Usage: rollback_rehearsal_integration.py SOURCE.json ANCHOR.json CURRENT.json")
    witness(*(Path(x).resolve() for x in sys.argv[1:]))
