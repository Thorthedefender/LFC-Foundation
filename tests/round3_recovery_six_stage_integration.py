"""Exact six-stage TEST preparation sequence, one disposable persistent host."""
from hashlib import sha256
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]

from selected_credentials_integration import run
from generation_activation_integration import files,manifest_at,state_at
from ecosystem_release import assemble
from bench_update.cache import CHANNEL
from bench_update.ci_evidence import prepare,sign,digest
from bench_update.rollback_rehearsal import arm,PLAN,CONSUMED,status as rehearsal_status
from bench_update.reports import BenchReportLog
from bench_update.persistent_runtime import private_read
from connected_bench_supervisor import watcher_lock
from stable_test_signing_supervisor_integration import HOST
from lfc_foundation.values import encode_canonical
from test_ci_gate import Reader,POLICY
from recovery_watcher_integration import witness
from recovery_dashboard_delivery_integration import dashboard_stage
from recovery_profile_export_integration import export
from selected_browser_recovery_integration import after as browser_recovery


def rollback_then_recover(s,epoch,current,target,after_v3=None):
    parent=s.root.parent;keys=parent/"keys"
    ed=keys/"release-ed25519.pub";p256=keys/"native-p256.pub"
    policy=encode_canonical(POLICY)
    def candidate(sequence):
        path=parent/f"kit-stage-{sequence}"
        assemble(current,path,CHANNEL,HOST,sequence,test_ed25519_key=keys/"release-ed25519.seed",
                 test_ed25519_public_sha256=digest(ed.read_bytes()),test_p256_key=keys/"native-p256.scalar",
                 test_p256_public_sha256=digest(p256.read_bytes()))
        review=parent/f"kit-stage-review-{sequence}";signed=parent/f"kit-stage-signed-{sequence}"
        pin=manifest_at(path)
        common=(path,HOST,ed.read_bytes(),digest(ed.read_bytes()),policy,digest(policy),pin,pin,True)
        raw=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),review)
        sign(*common,review,digest(raw),keys/"release-ed25519.seed",Reader(),signed)
        return pin,{**files(path),**files(signed)}
    fault_sha,fault=candidate(4);good_sha,good=candidate(5)
    initial=state_at(s.host)
    assert initial["highwater"]==3 and initial["current"].startswith("r-0000000003-")
    from bench_update.operator_status import _ExistingJournal
    journal=_ExistingJournal(s.host,s.cache.key,HOST,lambda:epoch)
    prior,_=journal._existing(journal.state()["current"]);expected=manifest_at(prior)
    options=(s.host,s.cache.root,s.cache.key,HOST)
    arm(*options,expected,fault_sha,confirm_test=True)
    assert (s.host/PLAN).is_file() and not (s.host/CONSUMED).exists()
    initial_bytes=private_read(s.host,"state.json",8192)
    source_files=[s.generation/n/(n+".sqlite3") for n in ("staff","reg","website")]
    def images():return [sha256(p.read_bytes()).hexdigest() for p in source_files]
    # Real selected account data from stages 2/3 already exists. The fault
    # must preserve that same owning snapshot, not just an empty datastore.
    before=images()
    with watcher_lock(s.host):
        reader=Reader();runtime,supervisor=s.build(s.evidence,reader)
        try:
            assert supervisor.tick()[0]=="current"
            wanted=runtime.diagnostic.active._state()
            s.source.files=fault;reader.results["jobs"][1]["conclusion"]="failure"
            assert supervisor.tick()[0]=="ci-denied"
            assert private_read(s.host,"state.json",8192)==initial_bytes and not (s.host/CONSUMED).exists()
            reader.results["jobs"][1]["conclusion"]="success"
            outcome,status=supervisor.tick()
            assert outcome=="rollback-verified" and status["current"]["sequence"]==3
            assert state_at(s.host)["highwater"]==4 and rehearsal_status(*options)["status"]=="consumed"
            assert runtime.diagnostic.active.continuity(wanted)
            assert supervisor.tick()[0]=="replay-denied"
            s.source.files=good
            outcome,status=supervisor.tick()
            assert outcome=="activated" and status["current"]["sequence"]==5
            assert runtime.diagnostic.active.continuity(wanted)
            assert manifest_at(journal._existing(journal.state()["current"])[0])==good_sha
            assert len([row for _,_,_,row in BenchReportLog(s.cache.root/"reports")._records()
                        if row["result"]=="test-rehearsal-health-failure"])==1
        finally:runtime.stop()
    s.assert_original()
    assert images()==before
    with watcher_lock(s.host):
        runtime,supervisor=s.build(s.evidence)
        try:
            assert supervisor.tick()[0]=="current" and runtime.diagnostic.active.continuity(wanted)
        finally:runtime.stop()
    assert images()==before
    print("PASS: phases 4/5 actual approved-channel post-health rollback, replay denial and known-good restart with existing credential/receipt data",flush=True)
    # The normal recovery witness now signs exact sequence 6, rather than
    # the four-stage shortcuts. Dashboard staging, independent profile
    # export and watcher activation all use the actual sequence 5 source.
    selected_proof=[]
    def finish(s,epoch,active,eid):
        browser_recovery(s,epoch,active,eid);selected_proof.append((active,eid))
    witness(s,epoch,target,after=finish,via_cache=True,via_profile_delivery=True,
            via_dashboard_delivery=dashboard_stage,before_activate=export)
    assert state_at(s.host)["current"].startswith("r-0000000006-") and state_at(s.host)["highwater"]==6
    assert images()==before
    print("PASS: all six exact signed local TEST stages; frozen lineage, rollback and selected v3 browser/native recovery",flush=True)
    if after_v3 is not None:
        assert len(selected_proof)==1
        after_v3(s,epoch,*selected_proof[0])


if __name__=="__main__":
    old,anchor,current,target=map(lambda p:Path(p).resolve(),sys.argv[1:])
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
        post_reopen=lambda s,epoch:rollback_then_recover(s,epoch,current,target))
