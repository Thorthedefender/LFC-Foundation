"""Actual approved-channel TEST v3 same-generation owner successor, rollback and restart."""
from pathlib import Path
from hashlib import sha256
from subprocess import CompletedProcess
from unittest.mock import patch
from contextlib import redirect_stdout
from io import StringIO
import json,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from selected_credentials_integration import run,denied
from recovery_watcher_integration import witness
from recovery_profile_export_integration import export
from generation_activation_integration import manifest_at,state_at,files
from ecosystem_release import assemble
from bench_update.cache import CHANNEL
from bench_update.ci_evidence import prepare,sign,digest
from bench_update.operator_status import _ExistingJournal
from bench_update.rollback_rehearsal import arm,CONSUMED
from bench_update.recovery_generation_validation import verify_committed
from bench_update.generation_status import generation_status
from bench_update.persistent_runtime import private_read
from stable_test_signing_supervisor_integration import HOST
from test_ci_gate import Reader,POLICY
from lfc_foundation.values import encode_canonical,decode_canonical
from bench_profile import profile_digest
import benchctl,connected_bench_supervisor as cli

def after(s,epoch,selected,eid,recipe):
    parent=s.root.parent;keys=parent/"keys";ed=keys/"release-ed25519.pub";pc=keys/"native-p256.pub"
    current=manifest_at(selected);initial=state_at(s.host);seq=initial["highwater"]+1
    policy=encode_canonical(POLICY)
    def candidate(sequence):
        path=parent/f"owner-successor-{sequence}"
        assemble(recipe,path,CHANNEL,HOST,sequence,test_ed25519_key=keys/"release-ed25519.seed",
                 test_ed25519_public_sha256=digest(ed.read_bytes()),test_p256_key=keys/"native-p256.scalar",
                 test_p256_public_sha256=digest(pc.read_bytes()))
        pin=manifest_at(path);review=parent/f"owner-review-{sequence}";signed=parent/f"owner-signed-{sequence}"
        common=(path,HOST,ed.read_bytes(),digest(ed.read_bytes()),policy,digest(policy),pin,pin,True)
        raw=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),review)
        sign(*common,review,digest(raw),keys/"release-ed25519.seed",Reader(),signed)
        return pin,{**files(path),**files(signed)}
    fault,fault_files=candidate(seq);good,good_files=candidate(seq+1)
    options=(s.host,s.cache.root,s.cache.key,HOST)
    proof=verify_committed(*options,selected,s.evidence,eid)
    paths=[g/n/(n+".sqlite3") for g in (proof["generation"],proof["source_generation"]) for n in ("staff","reg","website")]
    def images():return [sha256(p.read_bytes()).hexdigest() for p in paths]
    before=images();generations=set((s.host/"generations").iterdir())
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
    arm(*options,current,fault,confirm_test=True)
    s.source.files=fault_files
    reader.results["jobs"][1]["conclusion"]="failure"
    assert watch()==2 and state_at(s.host)==initial and not (s.host/CONSUMED).exists()
    reader.results["jobs"][1]["conclusion"]="success"
    assert watch()==0
    st=state_at(s.host);assert st["current"]==initial["current"] and st["highwater"]==seq and not st["blocked"],st
    assert images()==before and set((s.host/"generations").iterdir())==generations
    assert (s.host/CONSUMED).exists(), "Expected post-health rehearsal, not pre-health rollback"
    assert watch()==2
    assert state_at(s.host)==st
    s.source.files=good_files
    assert watch()==0
    st=state_at(s.host);assert st["highwater"]==seq+1 and not st["blocked"],st
    journal=_ExistingJournal(*[s.host,s.cache.key,HOST],lambda:epoch)
    active,_=journal._existing(st["current"]);assert manifest_at(active)==good
    result=verify_committed(*options,active,s.evidence,eid)
    assert result["generation"]==proof["generation"] and result["source_generation"]==proof["source_generation"]
    assert result["selected_continuity"]==proof["selected_continuity"] and result["anchor_release"]==selected
    assert images()==before and set((s.host/"generations").iterdir())==generations
    status=generation_status(*options,s.evidence,recovery_evidence_sha256=eid)
    assert status["current_manifest_sha256"]==good and status["generation_anchor_manifest_sha256"]==current
    assert status["selected_recovery_generation"] and not status["activation_authorized"]
    assert watch()==0 and state_at(s.host)==st
    link=s.host/"recovery-owner-successor-links"/(active.name+".json")
    raw=link.read_bytes()
    denied(lambda:verify_committed(*options,active,s.evidence,"0"*64))
    denied(lambda:verify_committed(*options,active,"0"*64,eid))
    moved=link.with_suffix(".saved")
    link.rename(moved)
    try:denied(lambda:verify_committed(*options,active,s.evidence,eid))
    finally:moved.rename(link)
    record=decode_canonical(raw)
    record["record"]["source_continuity"]="0"*64
    link.write_bytes(encode_canonical(record))
    try:denied(lambda:verify_committed(*options,active,s.evidence,eid))
    finally:link.write_bytes(raw)
    link.write_bytes(raw[:-1]+b"!")
    try:denied(lambda:verify_committed(*options,active,s.evidence,eid))
    finally:link.write_bytes(raw)
    assert images()==before and state_at(s.host)==st
    from selected_browser_recovery_integration import after as browser_recovery
    browser_recovery(s,epoch,active,eid)
    print("PASS: exact signed Owner37 successor rollback/replay, same v3 generation, frozen v2, restart and selected browser/native recovery",flush=True)

if __name__=="__main__":
    old,anchor,current,target,successor=map(lambda p:Path(p).resolve(),sys.argv[1:])
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
        post_reopen=lambda s,epoch:witness(s,epoch,target,via_cache=True,via_profile_delivery=True,before_activate=export,
          after=lambda s,epoch,selected,eid:after(s,epoch,selected,eid,successor)))
