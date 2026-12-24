"""Actual selected recovery TEST host creates only a new independent empty owning DB lab."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json,sqlite3,subprocess,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from selected_credentials_integration import run
from recovery_watcher_integration import witness
from recovery_profile_export_integration import export
from recovery_owner_successor_activation_integration import after
from generation_activation_integration import manifest_at
from selected_browser_recovery_integration import after as browser_recovery
from bench_update.recovery_generation_validation import verify_committed
from bench_update.operator_status import _locked
from stable_test_signing_supervisor_integration import HOST


def digest(raw):return sha256(raw).hexdigest()

def create_lab(s,active,eid):
    proof=verify_committed(s.host,s.cache.root,s.cache.key,HOST,active,s.evidence,eid)
    profile=s.root/"profile-recovery.json";marker=s.host/"host-binding.json";state=s.host/"state.json"
    watched=[profile,marker,state]+[g/n/(n+".sqlite3") for g in (proof["generation"],proof["source_generation"]) for n in ("staff","reg","website")]
    before={p:digest(p.read_bytes()) for p in watched}
    base=[sys.executable,"-E",str(ROOT/"scripts/operator/benchctl.py"),"--profile",str(profile),"database-lab-preview",
          "--expected-profile-sha256",digest(profile.read_bytes()),"--expected-host-binding-sha256",digest(marker.read_bytes()),
          "--expected-current-manifest-sha256",manifest_at(active)]
    for flag in ("--expected-profile-sha256","--expected-host-binding-sha256","--expected-current-manifest-sha256"):
        cmd=base.copy();cmd[cmd.index(flag)+1]="0"*64
        assert subprocess.run(cmd,capture_output=True,timeout=35).returncode==2
    with _locked(s.host/"connected-session.lock"):
        assert subprocess.run(base,capture_output=True,timeout=35).returncode==2
    view=json.loads(subprocess.run(base,capture_output=True,check=True,timeout=45).stdout)
    assert view["status"]=="reviewed-test-database-lab-preview" and not view["created"]
    assert view["plan"]["stores"]["staff"]["expected_migration"]==19 and view["plan"]["stores"]["reg"]["expected_migration"]==14
    assert not view["plan"]["existing_data_copied"] and not view["plan"]["active_generation_changes"]
    with TemporaryDirectory(prefix="lfc-selected-db-lab-") as td:
        parent=Path(td);output=parent/"new-lab"
        cmd=base.copy();cmd[cmd.index("database-lab-preview")]="database-lab-create"
        cmd+=["--expected-plan-sha256",view["plan_sha256"],"--output-dir",str(output),"--confirm-new-test-database-lab"]
        wrong=cmd.copy();wrong[wrong.index("--expected-plan-sha256")+1]="0"*64
        assert subprocess.run(wrong,capture_output=True,timeout=45).returncode==2 and not output.exists()
        nested=cmd.copy();nested[nested.index("--output-dir")+1]=str(s.root/"never-create-lab")
        assert subprocess.run(nested,capture_output=True,timeout=45).returncode==2 and not (s.root/"never-create-lab").exists()
        output.mkdir(mode=0o700);sentinel=output/"keep";sentinel.write_bytes(b"untouched")
        assert subprocess.run(cmd,capture_output=True,timeout=45).returncode==2 and sentinel.read_bytes()==b"untouched"
        actual=parent/"independent";cmd[cmd.index("--output-dir")+1]=str(actual)
        result=json.loads(subprocess.run(cmd,capture_output=True,check=True,timeout=240).stdout)
        assert result["created"] and not result["active_generation_changes"] and not result["production_authorized"]
        assert result["stores"]["staff"]["applied_migrations"]==19 and result["stores"]["reg"]["applied_migrations"]==14
        receipt=actual/"creation-receipt.json";assert digest(receipt.read_bytes())==result["receipt_sha256"]
        for name,tables in (("staff",("staff_local_credentials",)),("reg",("attendee_local_credentials","attendee_accounts")),("website",("editorial_pages","media_assets"))):
            with sqlite3.connect((actual/name/(name+".sqlite3")).as_uri()+"?mode=ro",uri=True) as db:
                assert db.execute("PRAGMA integrity_check").fetchone()==("ok",)
                for table in tables:assert db.execute("SELECT count(*) FROM "+table).fetchone()==(0,)
        saved={p:digest(p.read_bytes()) for p in actual.rglob("*") if p.is_file()}
        assert subprocess.run(cmd,capture_output=True,timeout=45).returncode==2
        assert saved=={p:digest(p.read_bytes()) for p in saved}
    assert before=={p:digest(p.read_bytes()) for p in watched}
    print("PASS: exact reviewed fresh independent owning TEST database lab, wrong profile/host/manifest/plan, busy/overlap/existing denied; zero copied credentials, signed migration versions and source/journal bytes unchanged",flush=True)


if __name__=="__main__":
    old,anchor,current,target,successor=map(lambda p:Path(p).resolve(),sys.argv[1:6])
    def selected(s,epoch,active,eid):
        def final(s,epoch,active,eid):
            browser_recovery(s,epoch,active,eid)
            create_lab(s,active,eid)
        import selected_browser_recovery_integration as browser
        with patch.object(browser,"after",side_effect=final):after(s,epoch,active,eid,successor)
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
        post_reopen=lambda s,epoch:witness(s,epoch,target,via_cache=True,via_profile_delivery=True,before_activate=export,after=selected))
