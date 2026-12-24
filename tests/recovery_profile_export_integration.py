"""Actual signed recovery review-plan and separate verified profile exports."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch
import json,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from selected_credentials_integration import run
from recovery_watcher_integration import witness
from bench_profile import load_profile,profile_digest
from bench_update.ci_evidence import digest
from bench_update.persistent_runtime import private_read
from test_ci_gate import Reader
import benchctl,connected_bench_supervisor as cli,recovery_profile_export as module


def export(s,expected,target,eid):
    path=s.root/"pre-recovery-profile.json";raw=path.read_bytes()
    previous=private_read(s.host,"state.json",8192)
    generations=set((s.host/"generations").iterdir())
    p256=s.root.parent/"keys/native-p256.pub"
    review=s.root/"recovery-review.json";out=s.root/"profile-recovery.json"
    base=["--profile",str(path)]
    flags=["--trusted-native-p256-key",str(p256),"--trusted-native-p256-key-sha256",digest(p256.read_bytes()),
           "--expected-current-manifest-sha256",expected,"--expected-candidate-manifest-sha256",target]
    def call(mode,extra):
        buf=StringIO()
        with redirect_stdout(buf):rc=benchctl.main(base+[mode,*extra])
        return rc,buf.getvalue()
    assert call("recovery-review-plan-export",flags+["--expected-profile-sha256","0"*64,"--confirm-reviewed-test-plan"])[0]==2
    assert not review.exists()
    rc,msg=call("recovery-review-plan-export",flags+["--expected-profile-sha256",profile_digest(path),"--confirm-reviewed-test-plan"])
    assert rc==0
    plan=json.loads(msg);pin=plan["review_plan_sha256"];plan_raw=review.read_bytes()
    assert pin==digest(plan_raw) and plan["status"]=="exported-private-review-plan"
    assert call("recovery-review-plan-export",flags+["--expected-profile-sha256",profile_digest(path),"--confirm-reviewed-test-plan"])[0]==2
    assert review.read_bytes()==plan_raw
    modes=[]
    def invoke(args,**kwargs):
        i=args.index(str(ROOT/"scripts/connected_bench_supervisor.py"));assert "recovery-cache-verify" in args
        modes.append(args)
        buf=StringIO()
        with patch.object(cli,"GitHubReleaseSource",return_value=s.source),patch.object(cli,"ReadOnlyActions",return_value=Reader()),patch.object(sys,"argv",args[i:]),redirect_stdout(buf):
            rc=cli.main()
        return CompletedProcess(args,rc,stdout=buf.getvalue().encode(),stderr=b"")
    def export_args(generation,pin):
        return ["--recovery-review-plan",str(review),"--expected-recovery-review-plan-sha256",pin,
                "--expected-generation-evidence-sha256",generation,"--confirm-reviewed-test-profile"]
    with patch.object(module,"run",side_effect=invoke):
        assert call("recovery-profile-export",export_args(eid,"0"*64))[0]==2 and not out.exists()
        assert not modes
        assert call("recovery-profile-export",export_args("0"*64,pin))[0]==2 and not out.exists()
        assert len(modes)==1
        rc,msg=call("recovery-profile-export",export_args(eid,pin));assert rc==0
        result=json.loads(msg);assert result["profile_sha256"]==profile_digest(out)
        profile=load_profile(out);assert profile.recovery_sha==eid and profile.migration_sha==s.evidence
        assert result["activation_authorized"] is False and result["generation_evidence_sha256"]==eid
        out_raw=out.read_bytes()
        assert call("recovery-profile-export",export_args(eid,pin))[0]==2 and out.read_bytes()==out_raw
        assert len(modes)==2
    assert path.read_bytes()==raw and review.read_bytes()==plan_raw
    assert private_read(s.host,"state.json",8192)==previous and set((s.host/"generations").iterdir())==generations
    print("PASS: independent exact reviewed plan export, actual signed inert verification, exclusive new profile, wrong evidence and overwrite denied; original profile/journal unchanged",flush=True)
    return out


if __name__=="__main__":
    old,anchor,current,target=map(lambda x:Path(x).resolve(),sys.argv[1:])
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
        post_reopen=lambda s,epoch:witness(s,epoch,target,via_cache=True,via_profile_delivery=True,before_activate=export))
