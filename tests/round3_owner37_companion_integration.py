"""Two mutually exclusive signed LOCAL TEST physical preparation tracks."""
from hashlib import sha256
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch
from contextlib import redirect_stdout
from io import StringIO
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from selected_credentials_integration import run
from round3_recovery_six_stage_integration import rollback_then_recover
from recovery_watcher_integration import witness
from recovery_profile_export_integration import export
from recovery_dashboard_delivery_integration import dashboard_stage
from recovery_owner_successor_activation_integration import after as owner_rollback
from generation_activation_integration import manifest_at,state_at,files
from ecosystem_release import assemble
from bench_update.cache import CHANNEL
from bench_update.ci_evidence import prepare,sign,digest
from bench_update.operator_status import _ExistingJournal
from bench_update.rollback_rehearsal import PLAN,CONSUMED
from bench_update.recovery_generation_validation import verify_committed
from bench_update.generation_status import generation_status
from stable_test_signing_supervisor_integration import HOST
from test_ci_gate import Reader,POLICY
from lfc_foundation.values import encode_canonical
from bench_profile import profile_digest
import benchctl,connected_bench_supervisor as cli


def standard(s,epoch,selected,eid,recipe,*,require_consumed=True):
    """Normal seq7 activation, preserving the prior one-shot state."""
    initial=state_at(s.host)
    assert initial["highwater"]==6 and (s.host/CONSUMED).is_file()==require_consumed
    assert (s.host/PLAN).is_file()==require_consumed
    plan=(s.host/PLAN).read_bytes() if require_consumed else None
    consumed=(s.host/CONSUMED).read_bytes() if require_consumed else None
    parent=s.root.parent;keys=parent/"keys";ed=keys/"release-ed25519.pub";pc=keys/"native-p256.pub"
    candidate=parent/"standard-owner37-seq7"
    assemble(recipe,candidate,CHANNEL,HOST,7,test_ed25519_key=keys/"release-ed25519.seed",
             test_ed25519_public_sha256=digest(ed.read_bytes()),test_p256_key=keys/"native-p256.scalar",
             test_p256_public_sha256=digest(pc.read_bytes()))
    expected=manifest_at(candidate);policy=encode_canonical(POLICY)
    review=parent/"standard-owner37-review";signed=parent/"standard-owner37-signed"
    common=(candidate,HOST,ed.read_bytes(),digest(ed.read_bytes()),policy,digest(policy),expected,expected,True)
    evidence=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),review)
    sign(*common,review,digest(evidence),keys/"release-ed25519.seed",Reader(),signed)
    options=(s.host,s.cache.root,s.cache.key,HOST)
    proof=verify_committed(*options,selected,s.evidence,eid)
    watched=[g/n/(n+".sqlite3") for g in (proof["generation"],proof["source_generation"]) for n in ("staff","reg","website")]
    before={p:sha256(p.read_bytes()).hexdigest() for p in watched}
    profile=s.root/"profile-recovery.json";reader=Reader()
    def invoke(argv,**kw):
        buf=StringIO();i=argv.index(str(ROOT/"scripts/connected_bench_supervisor.py"))
        with patch.object(sys,"argv",argv[i:]),redirect_stdout(buf),patch.object(cli,"GitHubReleaseSource",return_value=s.source),patch.object(cli,"ReadOnlyActions",return_value=reader):
            rc=cli.main()
        print(buf.getvalue(),flush=True)
        return CompletedProcess(argv,rc)
    def watch():
        with patch.object(benchctl,"run",side_effect=invoke):
            return benchctl.main(["--profile",str(profile),"watch","--once","--expected-profile-sha256",profile_digest(profile)])
    s.source.files={**files(candidate),**files(signed)}
    assert watch()==0
    state=state_at(s.host);assert state["highwater"]==7 and state["current"].startswith("r-0000000007-")
    journal=_ExistingJournal(s.host,s.cache.key,HOST,lambda:epoch);active,_=journal._existing(state["current"])
    assert manifest_at(active)==expected and not state["blocked"]
    final=verify_committed(*options,active,s.evidence,eid)
    assert final["generation"]==proof["generation"] and final["source_generation"]==proof["source_generation"]
    assert final["selected_continuity"]==proof["selected_continuity"] and final["anchor_release"]==selected
    status=generation_status(*options,s.evidence,recovery_evidence_sha256=eid)
    assert status["current_manifest_sha256"]==expected and status["generation_anchor_manifest_sha256"]==manifest_at(selected)
    assert watch()==0 and state_at(s.host)==state
    assert ((s.host/PLAN).read_bytes() if (s.host/PLAN).exists() else None)==plan
    assert ((s.host/CONSUMED).read_bytes() if (s.host/CONSUMED).exists() else None)==consumed
    assert before=={p:sha256(p.read_bytes()).hexdigest() for p in watched}
    print("PASS: normal seq7 same-generation Owner37 activation and restart, prior one-shot state retained",flush=True)


def alternate(s,epoch,target,successor):
    """Skip 4/5; reserve once-only test fault for 7 and recover exact 8."""
    assert state_at(s.host)["highwater"]==3 and not (s.host/PLAN).exists() and not (s.host/CONSUMED).exists()
    def selected(s,epoch,active,eid):
        assert state_at(s.host)["highwater"]==6
        owner_rollback(s,epoch,active,eid,successor)
        assert state_at(s.host)["current"].startswith("r-0000000008-") and (s.host/CONSUMED).exists()
        print("PASS: exact alternate 1/2/3/6/7/8 local stages, once-only Owner37 rollback and higher recovery",flush=True)
    witness(s,epoch,target,after=selected,via_cache=True,via_profile_delivery=True,
            via_dashboard_delivery=dashboard_stage,before_activate=export,sequence=6)


if __name__=="__main__":
    mode=sys.argv[1];old,anchor,current,target,successor=map(lambda p:Path(p).resolve(),sys.argv[2:])
    assert mode in ("standard","alternate")
    callback=(lambda s,epoch:rollback_then_recover(s,epoch,current,target,after_v3=lambda s,epoch,active,eid:standard(s,epoch,active,eid,successor))) if mode=="standard" else (lambda s,epoch:alternate(s,epoch,target,successor))
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,post_reopen=callback)
