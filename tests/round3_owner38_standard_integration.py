"""Exact standard local preparation: prior stage4 rollback, normal stage7 and 9."""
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
from round3_recovery_six_stage_integration import rollback_then_recover
from round3_owner37_companion_integration import standard
from generation_activation_integration import manifest_at,state_at,files
from ecosystem_release import assemble
from bench_update.cache import CHANNEL
from bench_update.ci_evidence import prepare,sign,digest
from bench_update.operator_status import _ExistingJournal
from bench_update.rollback_rehearsal import CONSUMED,arm
from bench_update.recovery_generation_validation import verify_committed
from bench_update.generation_status import generation_status
from stable_test_signing_supervisor_integration import HOST
from test_ci_gate import Reader,POLICY
from lfc_foundation.values import encode_canonical
from bench_profile import profile_digest
import benchctl,connected_bench_supervisor as cli


def owner38(s,epoch,original,eid,recipe):
    initial=state_at(s.host);assert initial["highwater"]==7 and (s.host/CONSUMED).is_file()
    consumed=(s.host/CONSUMED).read_bytes();j=_ExistingJournal(s.host,s.cache.key,HOST,lambda:epoch)
    predecessor,_=j._existing(initial["current"])
    options=(s.host,s.cache.root,s.cache.key,HOST);proof=verify_committed(*options,predecessor,s.evidence,eid)
    assert proof["anchor_release"]==original
    prior=s.host/"recovery-owner-successor-links"/(predecessor.name+".json")
    watched=[prior]+[g/n/(n+".sqlite3") for g in (proof["generation"],proof["source_generation"]) for n in ("staff","reg","website")]
    before={p:sha256(p.read_bytes()).hexdigest() for p in watched};generations=set((s.host/"generations").iterdir())
    parent=s.root.parent;keys=parent/"keys";ed=keys/"release-ed25519.pub";pc=keys/"native-p256.pub"
    candidate=parent/"standard-owner38-seq9"
    assemble(recipe,candidate,CHANNEL,HOST,9,test_ed25519_key=keys/"release-ed25519.seed",test_ed25519_public_sha256=digest(ed.read_bytes()),
             test_p256_key=keys/"native-p256.scalar",test_p256_public_sha256=digest(pc.read_bytes()))
    expected=manifest_at(candidate);policy=encode_canonical(POLICY);review=parent/"standard-owner38-review";signed=parent/"standard-owner38-signed"
    common=(candidate,HOST,ed.read_bytes(),digest(ed.read_bytes()),policy,digest(policy),expected,expected,True)
    evidence=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),review)
    sign(*common,review,digest(evidence),keys/"release-ed25519.seed",Reader(),signed)
    denied(lambda:arm(*options,manifest_at(predecessor),expected,confirm_test=True))
    assert (s.host/CONSUMED).read_bytes()==consumed
    profile=s.root/"profile-recovery.json";reader=Reader()
    def invoke(argv,**kw):
        buf=StringIO();i=argv.index(str(ROOT/"scripts/connected_bench_supervisor.py"))
        with patch.object(sys,"argv",argv[i:]),redirect_stdout(buf),patch.object(cli,"GitHubReleaseSource",return_value=s.source),patch.object(cli,"ReadOnlyActions",return_value=reader):rc=cli.main()
        print(buf.getvalue(),flush=True);return CompletedProcess(argv,rc)
    def watch():
        with patch.object(benchctl,"run",side_effect=invoke):return benchctl.main(["--profile",str(profile),"watch","--once","--expected-profile-sha256",profile_digest(profile)])
    s.source.files={**files(candidate),**files(signed)};assert watch()==0
    state=state_at(s.host);assert state["highwater"]==9 and not state["blocked"]
    active,_=j._existing(state["current"]);assert manifest_at(active)==expected
    final=verify_committed(*options,active,s.evidence,eid)
    assert final["generation"]==proof["generation"] and final["source_generation"]==proof["source_generation"] and final["anchor_release"]==original
    assert final["selected_continuity"]==proof["selected_continuity"]
    status=generation_status(*options,s.evidence,recovery_evidence_sha256=eid)
    assert status["current_manifest_sha256"]==expected and status["generation_anchor_manifest_sha256"]==manifest_at(original)
    assert watch()==0 and state_at(s.host)==state
    assert before=={p:sha256(p.read_bytes()).hexdigest() for p in watched} and set((s.host/"generations").iterdir())==generations
    assert (s.host/CONSUMED).read_bytes()==consumed
    print("PASS: exact standard 1/2/3/4/5/6/7/9 local route, stage4 consumed unchanged, stage9 normal Owner38 activation/restart, no rearm or DB copy",flush=True)


if __name__=="__main__":
    old,anchor,current,target,recipe37,recipe38=map(lambda p:Path(p).resolve(),sys.argv[1:])
    def after_v3(s,epoch,active,eid):
        standard(s,epoch,active,eid,recipe37);owner38(s,epoch,active,eid,recipe38)
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
        post_reopen=lambda s,epoch:rollback_then_recover(s,epoch,current,target,after_v3=after_v3))
