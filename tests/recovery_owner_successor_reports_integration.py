"""Real approved-channel rollback/activation history on selected v3 from both Master clients."""
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json,select,ssl,subprocess,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from selected_credentials_integration import run
from recovery_watcher_integration import witness
from recovery_profile_export_integration import export
from recovery_owner_successor_activation_integration import after
from selected_browser_recovery_integration import after as browser_recovery
from generation_activation_integration import state_at,manifest_at
from persistent_owner_reports_relay_integration import available_port,certificate
from bench_update.recovery_generation_validation import verify_committed
from bench_update.report_projection import read_report_snapshot
from stable_test_signing_supervisor_integration import HOST
from lfc_foundation.values import encode_canonical,new_id
from unittest.mock import patch

MASTER_WITNESS_COMMIT="67c46d1dfb0b9e82f9ca72c74218ae041f9c4995"
MASTER_WITNESS_TREE="26e968f20962e6d1c27070285f4e327ed85f2f79"
OWNER_SHA="7d902d25dd6dde6fccdb027677612614f81da7cfa9f9aa03e414c4cff45f7451"
ANDROID_SHA="b8c49f01b4ce469f84c2ff5307997b3d21f1002048f3cb8414563df300fcef2c"
def digest(raw):return sha256(raw).hexdigest()
def private(p,raw):p.write_bytes(raw);p.chmod(0o600);return p

def exact_witness(master):
    assert subprocess.check_output(["git","-C",str(master),"rev-parse","HEAD"],text=True).strip()==MASTER_WITNESS_COMMIT
    assert subprocess.check_output(["git","-C",str(master),"rev-parse","HEAD^{tree}"],text=True).strip()==MASTER_WITNESS_TREE
    assert not subprocess.check_output(["git","-C",str(master),"status","--porcelain"],text=True).strip()

def reports(s,epoch,active,eid,master,jar):
    exact_witness(master)
    profile=s.root/"profile-recovery.json";state=state_at(s.host)
    high=state["highwater"];fault=high-1
    proof=verify_committed(s.host,s.cache.root,s.cache.key,HOST,active,s.evidence,eid)
    cached_state=s.cache.state()
    assert cached_state["manifest_sha256"]==manifest_at(active)
    cached=s.cache.releases/cached_state["release"]
    assert s.host not in cached.parents and manifest_at(cached)==manifest_at(active)
    s.cache._verified(cached)
    artifact=cached/"lfc-thor-master-control-panel-0.1.0-dev.37.pyz"
    assert digest(artifact.read_bytes())==OWNER_SHA and digest(jar.read_bytes())==ANDROID_SHA
    snapshot=read_report_snapshot(s.cache.root)
    rows={(r["code"],r["release_sequence"]) for r in snapshot["rows"]}
    assert snapshot["status"]=="available" and {("UPDATE_ROLLBACK_VERIFIED",fault),("UPDATE_ACTIVATED",high)}<=rows,rows
    watched=[s.host/"state.json",s.host/"host-binding.json",profile]
    watched += [g/n/(n+".sqlite3") for g in (proof["generation"],proof["source_generation"]) for n in ("staff","reg","website")]
    watched += sorted((s.cache.root/"reports").glob("report-*.json"))
    before={p:digest(p.read_bytes()) for p in watched}
    with TemporaryDirectory(prefix="lfc-selected-owner37-reports-") as td:
        root=Path(td);status=root/"status";status.mkdir(mode=0o700);reports=root/"reports";reports.mkdir(mode=0o700)
        scert,skey=certificate(status,"status");rcert,rkey=certificate(reports,"report")
        sp=private(status/"proof.txt",b"synthetic-selected-status-proof-1234567890")
        rp=private(reports/"proof.txt",b"synthetic-selected-reports-proof-1234567890")
        org,event=new_id(),new_id();sport,rport=available_port(),available_port()
        while rport==sport:rport=available_port()
        sc=private(status/"config.json",encode_canonical({"org_id":org,"event_id":event,"origin":f"https://127.0.0.1:{sport}","ca_file":scert.name,"read_proof":sp.name}))
        rc=private(reports/"config.json",encode_canonical({"org_id":org,"event_id":event,"origin":f"https://127.0.0.1:{rport}","ca_file":rcert.name,"report_proof":rp.name}))
        base=[sys.executable,"-E",str(ROOT/"scripts/operator/benchctl.py"),"--profile",str(profile)]
        status_flags=["--status-config",str(sc),"--expected-status-config-sha256",digest(sc.read_bytes())]
        report_flags=["--report-config",str(rc),"--expected-report-config-sha256",digest(rc.read_bytes()),
                      "--report-certificate-sha256",digest(ssl.PEM_cert_to_DER_cert(rcert.read_text())),"--report-tls-key",str(rkey)]
        common=["--expected-profile-sha256",digest(profile.read_bytes())]
        binding=digest((s.host/"host-binding.json").read_bytes())
        commands=[
            (base+["owner-status-relay",*common,*status_flags,"--status-certificate-sha256",digest(ssl.PEM_cert_to_DER_cert(scert.read_text())),"--status-tls-key",str(skey)],"readonly-master-status-relay"),
            (base+["owner-reports-relay",*common,*status_flags,*report_flags,"--expected-host-binding-sha256",binding],"readonly-master-reports-relay")]
        def stop(proc):
            proc.terminate()
            try:proc.wait(timeout=10)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
            assert proc.returncode in (0,-15),proc.stderr.read()
        with ExitStack() as cleanup:
            for cmd,expected in commands:
                proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                cleanup.callback(stop,proc)
                assert select.select([proc.stdout],[],[],30)[0]
                assert json.loads(proc.stdout.readline())["status"]==expected
            # Exact retained signed Owner37 (not a host-root executable), actual TLS,
            # real OTP and P256 in both test-only portable protocol probes.
            subprocess.run([sys.executable,"-E",str(master/"tests/registered_reports_integration.py"),str(cached),str(artifact),
                            str(ROOT),str(profile),str(rc),str(rkey),str(sc),binding,str(jar),"--history",str(fault),str(high)],
                           check=True,timeout=750)
    assert before=={p:digest(p.read_bytes()) for p in watched} and state_at(s.host)==state
    assert sorted((s.cache.root/"reports").glob("report-*.json"))==sorted(p for p in watched if p.parent==s.cache.root/"reports")
    print("PASS: actual selected Owner37 recovery-profile report history from preceding rollback and current activation through both enabled native TEST clients; default denied, no journal/stores/report mutation",flush=True)

if __name__=="__main__":
    old,anchor,current,target,successor,master,jar=map(lambda p:Path(p).resolve(),sys.argv[1:])
    exact_witness(master)
    def after_selected(s,epoch,active,eid):
        browser_recovery(s,epoch,active,eid)
        reports(s,epoch,active,eid,master,jar)
    # Reuse the complete signed watcher integration unmodified; augment only
    # its actual selected browser recovery callback, not any serving runtime.
    import selected_browser_recovery_integration as browser
    with patch.object(browser,"after",side_effect=after_selected):
        run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
            post_reopen=lambda s,epoch:witness(s,epoch,target,via_cache=True,via_profile_delivery=True,before_activate=export,
                after=lambda s,epoch,selected,eid:after(s,epoch,selected,eid,successor)))
