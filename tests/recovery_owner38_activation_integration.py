"""Actual signed exact Owner37→Owner38 selected v3 continuation; no generic links."""
from hashlib import sha256
from pathlib import Path
from contextlib import redirect_stdout
from io import StringIO
from subprocess import CompletedProcess,check_output
from unittest.mock import patch
import sys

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
from stable_test_signing_supervisor_integration import HOST
from test_ci_gate import Reader,POLICY
from lfc_foundation.values import encode_canonical,decode_canonical
from bench_profile import profile_digest
import benchctl,connected_bench_supervisor as cli


def after(s,epoch,selected,eid,owner37,owner38,master,jar):
    parent=s.root.parent;keys=parent/"keys";ed=keys/"release-ed25519.pub";pc=keys/"native-p256.pub"
    policy=encode_canonical(POLICY);options=(s.host,s.cache.root,s.cache.key,HOST)
    original=verify_committed(*options,selected,s.evidence,eid)
    paths=[g/n/(n+".sqlite3") for g in (original["generation"],original["source_generation"]) for n in ("staff","reg","website")]
    def images():return [sha256(p.read_bytes()).hexdigest() for p in paths]
    before=images();generations=set((s.host/"generations").iterdir())
    profile=s.root/"profile-recovery.json";reader=Reader()
    def candidate(recipe,sequence,label):
        path=parent/f"owner38-{label}-{sequence}"
        assemble(recipe,path,CHANNEL,HOST,sequence,test_ed25519_key=keys/"release-ed25519.seed",
                 test_ed25519_public_sha256=digest(ed.read_bytes()),test_p256_key=keys/"native-p256.scalar",test_p256_public_sha256=digest(pc.read_bytes()))
        pin=manifest_at(path);review=parent/f"review38-{label}-{sequence}";signed=parent/f"signed38-{label}-{sequence}"
        common=(path,HOST,ed.read_bytes(),digest(ed.read_bytes()),policy,digest(policy),pin,pin,True)
        raw=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),review)
        sign(*common,review,digest(raw),keys/"release-ed25519.seed",Reader(),signed)
        return pin,{**files(path),**files(signed)}
    def invoke(argv,**kw):
        buf=StringIO();i=argv.index(str(ROOT/"scripts/connected_bench_supervisor.py"))
        with patch.object(sys,"argv",argv[i:]),redirect_stdout(buf),patch.object(cli,"GitHubReleaseSource",return_value=s.source),patch.object(cli,"ReadOnlyActions",return_value=reader):rc=cli.main()
        print(buf.getvalue(),flush=True);return CompletedProcess(argv,rc)
    def watch():
        with patch.object(benchctl,"run",side_effect=invoke):return benchctl.main(["--profile",str(profile),"watch","--once","--expected-profile-sha256",profile_digest(profile)])
    def current():
        j=_ExistingJournal(s.host,s.cache.key,HOST,lambda:epoch);return j._existing(j.state()["current"])[0]
    # A direct candidate skipping Owner37 must never select, even with valid
    # synthetic CI/native receipts and exact Owner38 component hashes.
    start=state_at(s.host);_,direct=candidate(owner38,start["highwater"]+1,"direct")
    s.source.files=direct;assert watch() in (0,2)
    assert current()==selected and images()==before and not (s.host/"recovery-owner38-links").exists()
    assert not state_at(s.host)["blocked"] and not state_at(s.host)["pending"]
    print("PASS: exact signed direct v3→Owner38 selection denied",flush=True)
    pin37,cohort37=candidate(owner37,state_at(s.host)["highwater"]+1,"predecessor");s.source.files=cohort37
    assert watch()==0;selected37=current();assert manifest_at(selected37)==pin37
    proof37=verify_committed(*options,selected37,s.evidence,eid)
    assert proof37["generation"]==original["generation"] and proof37["anchor_release"]==selected and images()==before
    prior=s.host/"recovery-owner-successor-links"/(selected37.name+".json");prior_raw=prior.read_bytes()
    initial=state_at(s.host);seq=initial["highwater"]+1
    fault,fault_files=candidate(owner38,seq,"fault");good,good_files=candidate(owner38,seq+1,"good")
    arm(*options,pin37,fault,confirm_test=True)
    s.source.files=fault_files;reader.results["jobs"][1]["conclusion"]="failure"
    assert watch()==2 and state_at(s.host)==initial and not (s.host/CONSUMED).exists()
    reader.results["jobs"][1]["conclusion"]="success";assert watch()==0
    st=state_at(s.host);assert current()==selected37 and st["highwater"]==seq and not st["blocked"]
    assert images()==before and (s.host/CONSUMED).exists() and prior.read_bytes()==prior_raw
    assert watch()==2 and state_at(s.host)==st
    s.source.files=good_files;assert watch()==0;active=current();assert manifest_at(active)==good
    st=state_at(s.host);assert st["highwater"]==seq+1 and not st["blocked"]
    proof=verify_committed(*options,active,s.evidence,eid)
    assert proof["generation"]==original["generation"] and proof["source_generation"]==original["source_generation"] and proof["anchor_release"]==selected
    assert proof["selected_continuity"]==proof37["selected_continuity"] and images()==before
    assert set((s.host/"generations").iterdir())==generations and prior.read_bytes()==prior_raw
    status=generation_status(*options,s.evidence,recovery_evidence_sha256=eid)
    assert status["current_manifest_sha256"]==good and status["generation_anchor_manifest_sha256"]==manifest_at(selected) and status["selected_recovery_generation"]
    assert watch()==0 and state_at(s.host)==st
    link=s.host/"recovery-owner38-links"/(active.name+".json");raw=link.read_bytes()
    for field in ("predecessor_link_sha256","predecessor_manifest_sha256","source_continuity"):
        changed=decode_canonical(raw);changed["record"][field]="0"*64;link.write_bytes(encode_canonical(changed))
        try:denied(lambda:verify_committed(*options,active,s.evidence,eid))
        finally:link.write_bytes(raw)
    for target in (prior,link):
        moved=target.with_suffix(".saved");target.rename(moved)
        try:denied(lambda:verify_committed(*options,active,s.evidence,eid))
        finally:moved.rename(target)
    assert images()==before and state_at(s.host)==st and prior.read_bytes()==prior_raw
    from selected_browser_recovery_integration import after as browser_recovery
    browser_recovery(s,epoch,active,eid)
    from selected_store_inventory_relay_integration import relay
    assert check_output(["git","-C",str(master),"rev-parse","HEAD"],text=True).strip()=="9c816b389b52507e1818bda4835bd29914e7c071"
    assert not check_output(["git","-C",str(master),"status","--porcelain"],text=True).strip()
    assert digest(jar.read_bytes())=="8f0308109db6875ec6bd86270cb93eb62f6dba6752e36e302c94fc39fc1e656d"
    relay(s,active,eid,plan=True,owner_consumer=(master,active,active/"lfc-thor-master-control-panel-0.1.0-dev.38.pyz",jar))
    print("PASS: exact Owner37 predecessor→Owner38 signed local rollback/replay/restart, same v3 and frozen v2, predecessor tamper/missing denied, actual browser/native selected recovery and both registered native portable inventory scopes",flush=True)

if __name__=="__main__":
    old,anchor,current,target,owner37,owner38,master,jar=map(lambda p:Path(p).resolve(),sys.argv[1:])
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
        post_reopen=lambda s,epoch:witness(s,epoch,target,via_cache=True,via_profile_delivery=True,before_activate=export,
            after=lambda s,epoch,selected,eid:after(s,epoch,selected,eid,owner37,owner38,master,jar)))
