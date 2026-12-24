"""Fresh exact focus local TEST route: reserve the one-shot fault for Owner38."""
from hashlib import sha256
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch
from contextlib import redirect_stdout
from io import StringIO
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from selected_credentials_integration import run,denied
from recovery_watcher_integration import witness
from recovery_profile_export_integration import export
from recovery_dashboard_delivery_integration import dashboard_stage
from round3_owner37_companion_integration import standard
from generation_activation_integration import manifest_at,state_at,files
from ecosystem_release import assemble
from bench_update.cache import CHANNEL
from bench_update.ci_evidence import prepare,sign,digest
from bench_update.operator_status import _ExistingJournal
from bench_update.rollback_rehearsal import PLAN,CONSUMED,arm
from bench_update.recovery_generation_validation import verify_committed
from bench_update.generation_status import generation_status
from stable_test_signing_supervisor_integration import HOST
from test_ci_gate import Reader,POLICY
from lfc_foundation.values import encode_canonical
from bench_profile import profile_digest
import benchctl,connected_bench_supervisor as cli


def focus(s,epoch,original,eid,recipe):
    initial=state_at(s.host)
    assert initial["highwater"]==7 and not (s.host/PLAN).exists() and not (s.host/CONSUMED).exists()
    journal=_ExistingJournal(s.host,s.cache.key,HOST,lambda:epoch)
    predecessor,_=journal._existing(initial["current"])
    options=(s.host,s.cache.root,s.cache.key,HOST)
    proof=verify_committed(*options,predecessor,s.evidence,eid)
    assert proof["anchor_release"]==original
    prior=s.host/"recovery-owner-successor-links"/(predecessor.name+".json")
    watched=[prior]+[g/n/(n+".sqlite3") for g in (proof["generation"],proof["source_generation"]) for n in ("staff","reg","website")]
    def images():return {p:sha256(p.read_bytes()).hexdigest() for p in watched}
    before=images();generations=set((s.host/"generations").iterdir())
    parent=s.root.parent;keys=parent/"keys";ed=keys/"release-ed25519.pub";pc=keys/"native-p256.pub"
    policy=encode_canonical(POLICY)
    def candidate(sequence):
        path=parent/f"focus-owner38-seq{sequence}"
        assemble(recipe,path,CHANNEL,HOST,sequence,test_ed25519_key=keys/"release-ed25519.seed",test_ed25519_public_sha256=digest(ed.read_bytes()),
                 test_p256_key=keys/"native-p256.scalar",test_p256_public_sha256=digest(pc.read_bytes()))
        expected=manifest_at(path);review=parent/f"focus-review-{sequence}";signed=parent/f"focus-signed-{sequence}"
        common=(path,HOST,ed.read_bytes(),digest(ed.read_bytes()),policy,digest(policy),expected,expected,True)
        evidence=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),review)
        sign(*common,review,digest(evidence),keys/"release-ed25519.seed",Reader(),signed)
        return expected,{**files(path),**files(signed)}
    fault,fault_files=candidate(9);good,good_files=candidate(10)
    profile=s.root/"profile-recovery.json";reader=Reader()
    def invoke(argv,**kw):
        buf=StringIO();i=argv.index(str(ROOT/"scripts/connected_bench_supervisor.py"))
        with patch.object(sys,"argv",argv[i:]),redirect_stdout(buf),patch.object(cli,"GitHubReleaseSource",return_value=s.source),patch.object(cli,"ReadOnlyActions",return_value=reader):rc=cli.main()
        print(buf.getvalue(),flush=True);return CompletedProcess(argv,rc)
    def watch():
        with patch.object(benchctl,"run",side_effect=invoke):return benchctl.main(["--profile",str(profile),"watch","--once","--expected-profile-sha256",profile_digest(profile)])
    arm(*options,manifest_at(predecessor),fault,confirm_test=True)
    s.source.files=fault_files;reader.results["jobs"][1]["conclusion"]="failure"
    assert watch()==2 and state_at(s.host)==initial and not (s.host/CONSUMED).exists()
    reader.results["jobs"][1]["conclusion"]="success";assert watch()==0
    rolled=state_at(s.host)
    assert rolled["highwater"]==9 and rolled["current"]==initial["current"] and not rolled["blocked"]
    consumed=(s.host/CONSUMED).read_bytes()
    assert images()==before and set((s.host/"generations").iterdir())==generations
    denied(lambda:arm(*options,manifest_at(predecessor),good,confirm_test=True))
    assert watch()==2 and state_at(s.host)==rolled
    s.source.files=good_files;assert watch()==0
    state=state_at(s.host);assert state["highwater"]==10 and not state["blocked"]
    active,_=journal._existing(state["current"]);assert manifest_at(active)==good
    final=verify_committed(*options,active,s.evidence,eid)
    assert final["generation"]==proof["generation"] and final["source_generation"]==proof["source_generation"] and final["anchor_release"]==original
    assert final["selected_continuity"]==proof["selected_continuity"]
    status=generation_status(*options,s.evidence,recovery_evidence_sha256=eid)
    assert status["current_manifest_sha256"]==good and status["generation_anchor_manifest_sha256"]==manifest_at(original)
    assert watch()==0 and state_at(s.host)==state
    assert images()==before and set((s.host/"generations").iterdir())==generations
    assert (s.host/CONSUMED).read_bytes()==consumed
    print("PASS: exact focus 1/2/3/6/7/9/10 local route, stage9 once-only rollback, stage10 normal activation/restart, no rearm or DB copy",flush=True)


if __name__=="__main__":
    old,anchor,current,target,recipe37,recipe38=map(lambda p:Path(p).resolve(),sys.argv[1:])
    def selected(s,epoch,original,eid):
        standard(s,epoch,original,eid,recipe37,require_consumed=False)
        focus(s,epoch,original,eid,recipe38)
    def after(s,epoch):
        assert state_at(s.host)["highwater"]==3 and not (s.host/PLAN).exists() and not (s.host/CONSUMED).exists()
        witness(s,epoch,target,after=selected,via_cache=True,via_profile_delivery=True,
                via_dashboard_delivery=dashboard_stage,before_activate=export,sequence=6)
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,post_reopen=after)
