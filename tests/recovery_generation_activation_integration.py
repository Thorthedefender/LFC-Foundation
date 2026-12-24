"""Actual signed disposable v3 journal selection, rollback and frozen lineage."""
from pathlib import Path
from hashlib import sha256
from contextlib import closing
import sqlite3,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from selected_credentials_integration import run,denied
from generation_activation_integration import manifest_at,files
from stable_test_signing_supervisor_integration import HOST
from bench_update.cache import CHANNEL
from bench_update.operator_status import _ExistingJournal,_locked
from bench_update.persistent_runtime import private_read
from bench_update.recovery_migration_preview import preview
from bench_update.recovery_generation_stage import stage
from bench_update.recovery_generation_validation import verify_committed,verify_pending
from bench_update.credential_generation_validation import verify_committed as verify_v2,verify_retained_for_recovery
from bench_update.recovery_generation_runtime import RecoveryGenerationRuntime
from bench_update.ci_evidence import prepare,sign,digest
from connected_bench_supervisor import watcher_lock
from ecosystem_release import assemble
from test_ci_gate import POLICY,Reader
from lfc_foundation.values import encode_canonical

def witness(s,epoch,recipe):
    parent=s.root.parent;keys=parent/"keys";public=(keys/"release-ed25519.pub").read_bytes();p256=(keys/"native-p256.pub").read_bytes()
    journal=_ExistingJournal(s.host,s.cache.key,HOST,lambda:epoch)
    old,_=journal._existing(journal.state()["current"]);expected=manifest_at(old)
    files_v2=[s.generation/n/(n+".sqlite3") for n in ("staff","reg","website")]
    # Prepare can create authenticated backups, but must not change the owning DB files.
    before=[sha256(p.read_bytes()).hexdigest() for p in files_v2]
    policy=encode_canonical(POLICY)
    def approved(seq,do_stage=True):
        target=parent/f"recovery-candidate-{seq}"
        assemble(recipe,target,CHANNEL,HOST,seq,test_ed25519_key=keys/"release-ed25519.seed",
                 test_ed25519_public_sha256=digest(public),test_p256_key=keys/"native-p256.scalar",test_p256_public_sha256=digest(p256))
        target_sha=manifest_at(target);review=parent/f"recovery-review-{seq}";signed=parent/f"recovery-ci-{seq}"
        common=(target,HOST,public,digest(public),policy,digest(policy),target_sha,target_sha,True)
        evidence=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),review)
        sign(*common,review,digest(evidence),keys/"release-ed25519.seed",Reader(),signed)
        s.source.files={**files(target),**files(signed)}
        if not do_stage:return target_sha,None
        current=preview(s.host,s.cache.root,s.cache.key,HOST,target,expected,s.evidence)
        result=stage(s.host,s.cache.root,s.cache.key,HOST,target,expected,s.evidence,target_sha,current["source_continuity_sha256"],
                     p256=p256,p256_sha=digest(p256),policy=policy,policy_sha=digest(policy),evidence=evidence,
                     evidence_signature=(signed/"ci-evidence.ed25519").read_bytes(),reader=Reader(),confirm_test_generation=True)
        return target_sha,result
    def build(stage_evidence):
        runtime,supervisor=s.build(s.evidence)
        runtime.diagnostic=RecoveryGenerationRuntime(runtime.diagnostic,stage_evidence)
        return runtime,supervisor
    def assert_old():
        state=journal.state();assert not state["blocked"] and state["pending"] is None
        current,_=journal._existing(state["current"]);assert manifest_at(current)==expected
        assert [sha256(p.read_bytes()).hexdigest() for p in files_v2]==before
        s.assert_original()
    start=journal.state()["highwater"]+1
    target,staged=approved(start)
    eid=staged["generation_evidence_sha256"]
    with watcher_lock(s.host):
        runtime,supervisor=build(eid)
        try:
            # Inject a health failure only after the real new diagnostic stack
            # was started and independently verified as the exact pending target.
            health=runtime.diagnostic.health
            observed=[]
            def fail(release):
                result=health(release)
                if release is not None and manifest_at(release)==target and result:
                    observed.append(True);return False
                return result
            runtime.diagnostic.health=fail
            outcome,report=supervisor.tick()
            assert outcome=="rollback-verified" and observed,(outcome,report)
            assert_old()
            assert supervisor.tick()[0]=="replay-denied"
        finally:runtime.stop()
    print("PASS: actual recovery generation health failure rolled back to unmodified v2 current",flush=True)
    target,staged=approved(start+1);eid=staged["generation_evidence_sha256"]
    with watcher_lock(s.host):
        runtime,supervisor=build(eid)
        try:
            activate=runtime.diagnostic.activate
            def crash(release):
                activate(release)
                if manifest_at(release)==target:raise KeyboardInterrupt
            runtime.diagnostic.activate=crash
            try:supervisor.tick()
            except KeyboardInterrupt:pass
            else:raise AssertionError("No controlled interruption")
            assert journal.state()["pending"] is not None
        finally:runtime.stop()
    # Pending journal recovery precedes any external CI/source check.
    with watcher_lock(s.host):
        runtime,supervisor=build(eid)
        saved=s.source.release
        def offline():raise OSError("synthetic source unavailable")
        s.source.release=offline
        try:
            assert supervisor.tick()[0]=="rollback-verified"
            assert_old()
        finally:s.source.release=saved;runtime.stop()
    print("PASS: interrupted pending v3 restart recovered v2 without network",flush=True)
    target,staged=approved(start+2);eid=staged["generation_evidence_sha256"]
    with watcher_lock(s.host):
        runtime,supervisor=build(eid)
        try:
            outcome,report=supervisor.tick();assert outcome=="activated",(outcome,report)
            with supervisor.session_release() as release:
                assert manifest_at(release)==target and runtime.health(release)
                args=(s.host,s.cache.root,s.cache.key,HOST,release,s.evidence,eid)
                proof=verify_committed(*args)
                assert proof["committed"] and not proof["pending"] and proof["source_generation"]==s.generation
                assert proof["generation"]==runtime.diagnostic.active.root
                denied(lambda:verify_pending(*args))
                denied(lambda:verify_committed(*args[:-1],"0"*64))
                denied(lambda:verify_v2(s.host,s.cache.root,s.cache.key,HOST,old,s.evidence))
                denied(lambda:verify_retained_for_recovery(s.host,s.cache.root,s.cache.key,HOST,old,s.evidence,release,"0"*64))
                with _locked(s.host/"update.lock"):
                    with closing(sqlite3.connect(proof["generation"]/"staff/staff.sqlite3")) as db:
                        assert db.execute("UPDATE organizations SET name=? WHERE id=?",("Synthetic committed v3 write",s.org)).rowcount==1
                        db.commit()
                    runtime.prepare(release)
                updated=verify_committed(*args)
                assert updated["selected_continuity"]!=proof["selected_continuity"]
                assert any((proof["generation"]/"backups").iterdir())
            assert [sha256(p.read_bytes()).hexdigest() for p in files_v2]==before
        finally:runtime.stop()
    with watcher_lock(s.host):
        runtime,supervisor=build(eid)
        try:
            outcome,report=supervisor.tick();assert outcome=="current",(outcome,report)
            with supervisor.session_release() as release:
                assert manifest_at(release)==target and runtime.health(release)
                proof=verify_committed(s.host,s.cache.root,s.cache.key,HOST,release,s.evidence,eid)
                with closing(sqlite3.connect((proof["generation"]/"staff/staff.sqlite3").as_uri()+"?mode=ro",uri=True)) as db:
                    assert db.execute("SELECT name FROM organizations WHERE id=?",(s.org,)).fetchone()==("Synthetic committed v3 write",)
            assert [sha256(p.read_bytes()).hexdigest() for p in files_v2]==before
        finally:runtime.stop()
    print("PASS: actual signed v3 selected, frozen v2 source/anchor verified, committed writes and backup survived watcher restart",flush=True)

if __name__=="__main__":
    old,anchor,current,target=map(lambda x:Path(x).resolve(),sys.argv[1:])
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,post_reopen=lambda s,epoch:witness(s,epoch,target))
