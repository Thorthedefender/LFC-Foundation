"""Real stable TEST signer: artifact-identical successor links and crash recovery."""
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json,multiprocessing,os,signal,sqlite3,subprocess,sys,time

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from generation_activation_integration import Scenario,files,manifest_at,state_at,HOST
from provision_test_signing import provision_test_signing
from ecosystem_release import assemble,verify
from bench_update.cache import CHANNEL
from bench_update.ci_evidence import prepare,sign,digest
from bench_update.generation_validation import verify_committed_generation
from bench_update.operator_status import _locked
from bench_update.persistent_runtime import PersistentDiagnosticRuntime
from connected_bench_supervisor import watcher_lock
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.values import encode_canonical
from test_ci_gate import Reader,POLICY
from local_bootstrap_integration import Offline


def retained_path(scenario,sequence,release):
    data=json.loads((release/"manifest.json").read_bytes())
    return scenario.host/"releases"/f"r-{sequence:010d}-{data['release_id']}"


def link_path(scenario,sequence,release):
    return scenario.host/"generation-links"/(retained_path(scenario,sequence,release).name+".json")


def link_record(scenario,sequence,release):
    return json.loads(link_path(scenario,sequence,release).read_bytes())["record"]


def selected(scenario,runtime,supervisor,sequence,release):
    with supervisor.session_release() as committed:
        assert manifest_at(committed)==manifest_at(release) and runtime.health(committed)
    assert state_at(scenario.host)["current"]==retained_path(scenario,sequence,release).name
    assert runtime.diagnostic.active.root==scenario.generation
    scenario.assert_original()


def change(scenario,text):
    with _locked(scenario.host/"connected-session.lock"),_locked(scenario.host/"update.lock"):
        with closing(sqlite3.connect(scenario.generation/"staff"/"staff.sqlite3")) as conn:
            conn.execute("UPDATE organizations SET name=? WHERE id=?",(text,scenario.org));conn.commit()


def assert_change(scenario,text):
    with closing(sqlite3.connect(scenario.generation/"staff"/"staff.sqlite3")) as conn:
        assert conn.execute("SELECT name FROM organizations WHERE id=?",(scenario.org,)).fetchone()==(text,)


def assert_restart(scenario,sequence,release,evidence):
    with watcher_lock(scenario.host):
        runtime,supervisor=scenario.build(evidence)
        try:
            assert supervisor.tick()[0]=="current"
            selected(scenario,runtime,supervisor,sequence,release)
        finally:runtime.stop()


def run(old_recipe,new_recipe):
    with TemporaryDirectory(prefix="lfc-generation-link-",dir="/tmp") as td:
        root=Path(td);private=root/"keys"
        pins=provision_test_signing(private,confirm_test_only=True)
        public=private/"release-ed25519.pub";p256=private/"native-p256.pub"
        ed_key=private/"release-ed25519.seed";p_key=private/"native-p256.scalar"
        opts={"test_ed25519_key":ed_key,"test_ed25519_public_sha256":pins["ed25519_public_sha256"],
              "test_p256_key":p_key,"test_p256_public_sha256":pins["p256_public_sha256"]}
        releases={};payloads={};policy=encode_canonical(POLICY)
        for number in range(1,8):
            release=root/f"sequence{number}";releases[number]=release
            assemble(old_recipe if number in (1,7) else new_recipe,release,CHANNEL,HOST,number,**opts)
            verify(release,public,CHANNEL,HOST,require_native_receipts=True,p256_key=p256,require_p256=True)
            if number==1:continue
            rd=root/f"review-{number}";signed=root/f"signed-{number}";sha=manifest_at(release)
            common=(release,HOST,public.read_bytes(),pins["ed25519_public_sha256"],policy,digest(policy),sha,sha,True)
            evidence=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),rd)
            sign(*common,rd,digest(evidence),ed_key,Reader(),signed)
            payloads[number]={**files(release),**files(signed)}
        cert,key=root/"tls-cert.pem",root/"tls-key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256",
            "-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-link",
            "-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600)
        scenario=Scenario(root/"linked",releases[1],releases[2],public,cert,key,payloads[2])
        reader=Reader()
        with watcher_lock(scenario.host):
            runtime,supervisor=scenario.build(scenario.evidence,reader)
            try:
                assert supervisor.tick()[0]=="activated"
                selected(scenario,runtime,supervisor,2,releases[2])
                change(scenario,"Synthetic write after migration")
                scenario.source.files=dict(payloads[3]);reader.results["jobs"][1]["conclusion"]="failure"
                assert supervisor.tick()==("ci-denied",None)
                assert not link_path(scenario,3,releases[3]).exists()
                reader.results["jobs"][1]["conclusion"]="success"
                before=runtime.diagnostic.active._state()
                outcome,report=supervisor.tick()
                assert outcome=="activated" and report["current"]["sequence"]==3,(outcome,report)
                selected(scenario,runtime,supervisor,3,releases[3])
                assert runtime.diagnostic.active.continuity(before)
                link3=link_record(scenario,3,releases[3])
                assert link3["anchor_release"]==retained_path(scenario,2,releases[2]).name
                assert link3["previous_release"]==link3["anchor_release"] and link3["source_continuity"]==before
                change(scenario,"Synthetic write after linked update")
            finally:runtime.stop()
        assert_restart(scenario,3,releases[3],scenario.evidence)
        assert_change(scenario,"Synthetic write after linked update")
        print("PASS actual signed same-artifact successor commits on selected migrated stores, CI denial creates no link, restart preserves new writes.",flush=True)
        # Failure after starting the same generation must rollback to the
        # earlier committed linked release, not to the original or stage.
        with watcher_lock(scenario.host):
            runtime,supervisor=scenario.build(scenario.evidence)
            try:
                assert supervisor.tick()[0]=="current"
                scenario.source.files=dict(payloads[4]);prior=runtime.diagnostic.active._state()
                original_activate=PersistentDiagnosticRuntime.activate
                def fail_after_start(runtime,release):
                    original_activate(runtime,release)
                    if manifest_at(release)==manifest_at(releases[4]):
                        raise ReleaseError("Synthetic linked candidate failure")
                with patch.object(PersistentDiagnosticRuntime,"activate",fail_after_start):
                    outcome,report=supervisor.tick()
                assert outcome=="rollback-verified" and report["current"]["sequence"]==3
                selected(scenario,runtime,supervisor,3,releases[3]);assert runtime.diagnostic.active.continuity(prior)
                assert link_path(scenario,4,releases[4]).exists() and supervisor.tick()[0]=="replay-denied"
                scenario.source.files=dict(payloads[5])
                assert supervisor.tick()[0]=="activated"
                selected(scenario,runtime,supervisor,5,releases[5])
                link5=link_record(scenario,5,releases[5])
                assert link5["previous_release"]==retained_path(scenario,3,releases[3]).name,link5
                assert link5["anchor_release"]==link3["anchor_release"]
                change(scenario,"Synthetic write after two-link chain")
            finally:runtime.stop()
        assert_restart(scenario,5,releases[5],scenario.evidence)
        assert_change(scenario,"Synthetic write after two-link chain")
        # Changed/removed local link fails closed even though the signed
        # current release itself remains valid. Restore only these synthetic
        # fixture bytes; no fallback and no journal mutation.
        target_link=link_path(scenario,5,releases[5]);valid=target_link.read_bytes()
        committed=(scenario.host/"state.json").read_bytes()
        row=json.loads(valid);row["record"]["source_continuity"]="0"*64
        bad_link=encode_canonical(row)
        # Already-running watcher must fail closed too, not merely on restart.
        with watcher_lock(scenario.host):
            runtime,supervisor=scenario.build(scenario.evidence)
            try:
                assert supervisor.tick()[0]=="current"
                target_link.write_bytes(bad_link)
                assert supervisor.tick()[0]=="manual-recovery-required" and runtime.diagnostic.active is None
                assert (scenario.host/"state.json").read_bytes()==committed
                target_link.write_bytes(valid)
                assert supervisor.tick()[0]=="current"
            finally:runtime.stop()
        target_link.write_bytes(bad_link)
        def denied():
            with watcher_lock(scenario.host):
                runtime,supervisor=scenario.build(scenario.evidence)
                try:assert supervisor.tick()[0]=="manual-recovery-required" and runtime.diagnostic.active is None
                finally:runtime.stop()
            assert (scenario.host/"state.json").read_bytes()==committed
            scenario.assert_original()
        denied();target_link.write_bytes(valid)
        hidden=target_link.with_suffix(".fixture-hidden");target_link.rename(hidden)
        try:denied()
        finally:hidden.rename(target_link)
        assert_restart(scenario,5,releases[5],scenario.evidence)
        print("PASS incompatible/tampered or absent link cannot select data; failed link retained inert, valid chain bypasses consumed failed release.",flush=True)
        # Crash after linked target health and existing journal pending.
        scenario.source.files=dict(payloads[6]);ctx=multiprocessing.get_context("fork")
        parent,child=ctx.Pipe(duplex=False)
        def worker():
            parent.close()
            with watcher_lock(scenario.host):
                runtime,supervisor=scenario.build(scenario.evidence)
                selected=runtime.diagnostic
                check=selected.continuity
                def interrupt(expected):
                    valid=check(expected)
                    assert valid and selected.pending_link is not None
                    child.send([p.pid for p,_ in selected.active.processes.values()])
                    while True:time.sleep(1)
                selected.continuity=interrupt
                supervisor.tick()
        process=ctx.Process(target=worker);process.start();child.close()
        try:
            assert parent.poll(180)
            pids=parent.recv();assert len(pids)==4
            state=state_at(scenario.host)
            assert state["current"]==retained_path(scenario,5,releases[5]).name and state["pending"] is not None
            os.kill(process.pid,signal.SIGKILL);process.join(10);assert process.exitcode==-signal.SIGKILL
            def running(pid):
                try:return Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].strip().split()[0]!="Z"
                except FileNotFoundError:return False
            deadline=time.monotonic()+15
            while any(running(pid) for pid in pids) and time.monotonic()<deadline:time.sleep(.1)
            assert not any(running(pid) for pid in pids)
        finally:
            if process.is_alive():process.kill();process.join(10)
            parent.close()
        scenario.cache.source=Offline()
        reader=Reader()
        with watcher_lock(scenario.host):
            runtime,supervisor=scenario.build(scenario.evidence,reader)
            try:
                outcome,report=supervisor.tick()
                assert outcome=="rollback-verified" and report["current"]["sequence"]==5
                assert not reader.calls
                selected(scenario,runtime,supervisor,5,releases[5])
                assert_change(scenario,"Synthetic write after two-link chain")
            finally:runtime.stop()
        scenario.cache.source=scenario.source
        scenario.source.files=dict(payloads[7])
        with watcher_lock(scenario.host):
            runtime,supervisor=scenario.build(scenario.evidence)
            try:
                outcome,report=supervisor.tick()
                assert outcome=="rollback-verified" and report["current"]["sequence"]==5
                assert not link_path(scenario,7,releases[7]).exists()
                selected(scenario,runtime,supervisor,5,releases[5])
                assert_change(scenario,"Synthetic write after two-link chain")
            finally:runtime.stop()
        print("PASS actual SIGKILL after linked candidate health; offline recovery reopens exact committed linked generation, incompatible different artifact cohort denied; original remains unchanged.",flush=True)


if __name__=="__main__":
    if len(sys.argv)!=3:raise SystemExit("usage: generation_link_integration.py OLD_RECIPE NEW_RECIPE")
    run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute())
