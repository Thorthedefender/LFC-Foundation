"""Actual signed current37 → inert v3 generation with independent synthetic CI review."""
from pathlib import Path
from hashlib import sha256
import sys,sqlite3
from contextlib import closing
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from selected_credentials_integration import run,denied
from generation_activation_integration import manifest_at
from stable_test_signing_supervisor_integration import HOST
from bench_update.cache import CHANNEL
from bench_update.operator_status import _ExistingJournal,_locked
from bench_update.persistent_runtime import private_read
from bench_update.recovery_migration_preview import preview
from bench_update.recovery_generation_stage import stage,verify_staged
from bench_update.ci_evidence import prepare,sign,digest
from ecosystem_release import assemble
from test_ci_gate import POLICY,Reader
from lfc_foundation.values import encode_canonical,decode_canonical

def witness(s,epoch,recipe):
    keys=s.root.parent/"keys"
    public=(keys/"release-ed25519.pub").read_bytes();p256=(keys/"native-p256.pub").read_bytes()
    journal=_ExistingJournal(s.host,s.cache.key,HOST,lambda:epoch)
    selected,_=journal._existing(journal.state()["current"]);expected=manifest_at(selected)
    sequence=journal.state()["highwater"]+1
    target=s.root.parent/"v3-candidate"
    assemble(recipe,target,CHANNEL,HOST,sequence,test_ed25519_key=keys/"release-ed25519.seed",test_ed25519_public_sha256=digest(public),
             test_p256_key=keys/"native-p256.scalar",test_p256_public_sha256=digest(p256))
    candidate=manifest_at(target);policy=encode_canonical(POLICY)
    review=s.root.parent/"v3-review";signed=s.root.parent/"v3-ci"
    common=(target,HOST,public,digest(public),policy,digest(policy),candidate,candidate,True)
    evidence=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),review)
    sign(*common,review,digest(evidence),keys/"release-ed25519.seed",Reader(),signed)
    kwargs=dict(p256=p256,p256_sha=digest(p256),policy=policy,policy_sha=digest(policy),evidence=evidence,
                evidence_signature=(signed/"ci-evidence.ed25519").read_bytes(),reader=Reader())
    # Same exact already-reviewed source continuity, no data or journal writes.
    report=preview(s.host,s.cache.root,s.cache.key,HOST,target,expected,s.evidence)
    continuity=report["source_continuity_sha256"]
    original=private_read(s.host,"state.json",8192)
    files=[s.generation/n/(n+".sqlite3") for n in ("staff","reg","website")]
    before=[sha256(p.read_bytes()).hexdigest() for p in files]
    args=(s.host,s.cache.root,s.cache.key,HOST,target,expected,s.evidence,candidate,continuity)
    denied(lambda:stage(*args,**kwargs))
    denied(lambda:stage(*args[:-1],"0"*64,confirm_test_generation=True,**kwargs))
    bad=dict(kwargs,p256_sha="0"*64)
    denied(lambda:stage(*args,confirm_test_generation=True,**bad))
    bad=dict(kwargs,evidence_signature=b"\0"*64)
    denied(lambda:stage(*args,confirm_test_generation=True,**bad))
    failed=Reader();failed.results["jobs"][1]["conclusion"]="failure"
    denied(lambda:stage(*args,confirm_test_generation=True,**dict(kwargs,reader=failed)))
    with _locked(s.host/"connected-session.lock"):
        denied(lambda:stage(*args,confirm_test_generation=True,**kwargs))
    result=stage(*args,confirm_test_generation=True,**kwargs)
    assert result["schema_version"]==3 and result["activation_authorized"] is False
    eid=result["generation_evidence_sha256"];vargs=(*args[:-1],eid)
    assert verify_staged(*vargs,**kwargs)==result
    denied(lambda:verify_staged(*vargs[:-1],"0"*64,**kwargs))
    denied(lambda:stage(*args,confirm_test_generation=True,**kwargs))
    new=s.host/"generations"/result["generation_id"]
    row=decode_canonical(private_read(new,"generation-evidence.json",8192))
    assert row["source_generation_id"]==s.generation.name and row["credential_anchor_evidence_sha256"]==s.evidence
    oldkey=private_read(s.generation,"backup-key.bin",32)
    newkey=private_read(new,"backup-key.bin",32)
    assert oldkey!=newkey and row["source_backup_key_sha256"]==digest(oldkey) and row["target_backup_key_sha256"]==digest(newkey)
    # Only the disposable staged directory is tampered in this negative test.
    keypath=new/"backup-key.bin";keypath.write_bytes(b"Z"*32)
    try:denied(lambda:verify_staged(*vargs,**kwargs))
    finally:keypath.write_bytes(newkey)
    assert verify_staged(*vargs,**kwargs)==result
    assert private_read(s.host,"state.json",8192)==original
    assert [sha256(p.read_bytes()).hexdigest() for p in files]==before
    assert journal.state()["pending"] is None
    # A legitimate intervening write to the synthetic selected source must
    # make the previously reviewed staged generation stale; never select it.
    with _locked(s.host/"connected-session.lock"),_locked(s.host/"update.lock"):
        with closing(sqlite3.connect(files[0])) as db:
            assert db.execute("UPDATE organizations SET name=? WHERE id=?",("Synthetic later source write",s.org)).rowcount==1
            db.commit()
    denied(lambda:verify_staged(*vargs,**kwargs))
    assert private_read(s.host,"state.json",8192)==original
    assert journal.state()["pending"] is None
    print("PASS: exact signed v3 inert stage, independent backup custody/old v2 anchor, source and journal unchanged, wrong trust/CI/continuity/lease/replay, staged tamper and stale source denied.",flush=True)

if __name__=="__main__":
    old,anchor,current,target=map(lambda x:Path(x).resolve(),sys.argv[1:])
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,post_reopen=lambda s,epoch:witness(s,epoch,target))
