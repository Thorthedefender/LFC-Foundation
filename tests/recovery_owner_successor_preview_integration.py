"""Actual signed local selected recovery v3 -> exact owner-only successor preview."""
from hashlib import sha256
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from selected_credentials_integration import run,denied
from recovery_watcher_integration import witness
from generation_activation_integration import manifest_at,state_at,files
from recovery_profile_export_integration import export
from ecosystem_release import assemble
from bench_update.cache import CHANNEL
from bench_update.ci_evidence import prepare,sign,digest
from bench_update.operator_status import _locked
from bench_update.persistent_runtime import private_read
from bench_update.recovery_generation_validation import verify_committed
from bench_update.recovery_owner_successor_preview import preview
from stable_test_signing_supervisor_integration import HOST
from test_ci_gate import Reader,POLICY
from lfc_foundation.values import encode_canonical

def after(s,epoch,selected,eid,recipe):
    parent=s.root.parent;keys=parent/"keys";ed=keys/"release-ed25519.pub";pc=keys/"native-p256.pub"
    seq=state_at(s.host)["highwater"]+1;candidate=parent/"reviewed-owner-successor"
    assemble(recipe,candidate,CHANNEL,HOST,seq,test_ed25519_key=keys/"release-ed25519.seed",
             test_ed25519_public_sha256=digest(ed.read_bytes()),test_p256_key=keys/"native-p256.scalar",
             test_p256_public_sha256=digest(pc.read_bytes()))
    target=manifest_at(candidate);current=manifest_at(selected)
    policy=encode_canonical(POLICY);review=parent/"owner-review";signed=parent/"owner-signed"
    common=(candidate,HOST,ed.read_bytes(),digest(ed.read_bytes()),policy,digest(policy),target,target,True)
    raw=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),review)
    sign(*common,review,digest(raw),keys/"release-ed25519.seed",Reader(),signed)
    evidence=(signed/"ci-evidence.json").read_bytes();signature=(signed/"ci-evidence.ed25519").read_bytes()
    with _locked(s.host/"connected-session.lock"),_locked(s.host/"update.lock"):
        proof=verify_committed(s.host,s.cache.root,s.cache.key,HOST,selected,s.evidence,eid)
    before=private_read(s.host,"state.json",8192);generations=set((s.host/"generations").iterdir())
    paths=[g/n/(n+".sqlite3") for g in (proof["generation"],proof["source_generation"]) for n in ("staff","reg","website")]
    images={p:sha256(p.read_bytes()).hexdigest() for p in paths}
    args=(s.host,s.cache.root,s.cache.key,HOST,candidate,current,s.evidence,eid,target)
    kw={"p256":pc.read_bytes(),"p256_sha":digest(pc.read_bytes()),"policy":policy,"policy_sha":digest(policy),
        "evidence":evidence,"signature":signature,"reader":Reader()}
    denied(lambda:preview(*args[:-1],"0"*64,**kw))
    denied(lambda:preview(*args,**{**kw,"p256_sha":"0"*64}))
    denied(lambda:preview(*args,**{**kw,"signature":b"0"*64}))
    denied(lambda:preview(*args[:5],"0"*64,*args[6:],**kw))
    with _locked(s.host/"connected-session.lock"):denied(lambda:preview(*args,**kw))
    result=preview(*args,**kw)
    assert result["status"]=="reviewed-owner-successor-preview" and result["candidate_sequence"]==seq
    assert result["owning_stores_unchanged"] and not result["activation_authorized"] and not result["staged"]
    assert result["source_continuity_sha256"]==proof["selected_continuity"]
    assert private_read(s.host,"state.json",8192)==before and set((s.host/"generations").iterdir())==generations
    assert images=={p:sha256(p.read_bytes()).hexdigest() for p in paths}
    # Same independently reviewed successor from the actual approved-channel
    # typed profile preview path. The ordinary cache may stage bytes; no
    # release selection, new generation or owning-store change is permitted.
    import benchctl,connected_bench_supervisor as cli
    from subprocess import CompletedProcess
    from contextlib import redirect_stdout
    from io import StringIO
    from unittest.mock import patch
    import json
    s.source.files={**files(candidate),**files(signed)}
    profile=s.root/"profile-recovery.json"
    flags=["--trusted-native-p256-key",str(pc),"--trusted-native-p256-key-sha256",digest(pc.read_bytes()),
           "--expected-current-manifest-sha256",current,"--expected-candidate-manifest-sha256",target]
    def invoke(argv,**kw):
        buf=StringIO();i=argv.index(str(ROOT/"scripts/connected_bench_supervisor.py"))
        with patch.object(sys,"argv",argv[i:]),redirect_stdout(buf),patch.object(cli,"GitHubReleaseSource",return_value=s.source),patch.object(cli,"ReadOnlyActions",return_value=Reader()):
            rc=cli.main()
        return CompletedProcess(argv,rc,stdout=buf.getvalue().encode(),stderr=b"")
    # benchctl invokes the typed command with inherited stdout, so capture
    # the real canonical output of the in-process CLI explicitly.
    outputs=[]
    def typed(argv,**kw):
        result=invoke(argv,**kw);outputs.append(result);return result
    with patch.object(benchctl,"run",side_effect=typed):
        assert benchctl.main(["--profile",str(profile),"recovery-owner-successor-preview",*flags])==0
    actual=json.loads(outputs[-1].stdout)
    assert actual=={**result,"delivery_verified":True,"delivery_manifest_sha256":target}
    assert private_read(s.host,"state.json",8192)==before and set((s.host/"generations").iterdir())==generations
    assert images=={p:sha256(p.read_bytes()).hexdigest() for p in paths}
    print("PASS: signed Owner37 Windows23 Android21 exact compatible recovery preview; CI/native evidence/lease/current denial and frozen v2/active v3 stores unchanged; no selection.",flush=True)

if __name__=="__main__":
    old,anchor,current,target,successor=map(lambda p:Path(p).resolve(),sys.argv[1:])
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
        post_reopen=lambda s,epoch:witness(s,epoch,target,via_cache=True,via_profile_delivery=True,before_activate=export,
                                         after=lambda s,epoch,selected,eid:after(s,epoch,selected,eid,successor)))
