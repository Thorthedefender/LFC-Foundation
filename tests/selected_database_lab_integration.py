"""Actual selected recovery TEST host creates only a new independent empty owning DB lab."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json,sqlite3,subprocess,sys,shutil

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
        inspect=base.copy();inspect[inspect.index("database-lab-preview")]="database-lab-inspect"
        inspect += ["--expected-plan-sha256",view["plan_sha256"],"--expected-receipt-sha256",result["receipt_sha256"],"--lab-dir",str(actual)]
        meta=json.loads(subprocess.run(inspect,capture_output=True,check=True,timeout=45).stdout)
        assert meta["read_only"] and meta["stores"]==result["stores"] and "snapshot_sha256" not in json.dumps(meta)
        wrong=inspect.copy();wrong[wrong.index("--expected-receipt-sha256")+1]="0"*64
        assert subprocess.run(wrong,capture_output=True,timeout=45).returncode==2
        key=parent/"disposable.key";key.write_bytes(bytes(range(32)));key.chmod(0o600)
        backup=inspect.copy();backup[backup.index("database-lab-inspect")]="database-lab-backup-restore"
        restored=parent/"recovery"
        backup += ["--backup-key",str(key),"--expected-backup-key-sha256",digest(key.read_bytes()),"--output-dir",str(restored),"--confirm-isolated-test-restore"]
        wrong=backup.copy();wrong[wrong.index("--expected-backup-key-sha256")+1]="0"*64
        assert subprocess.run(wrong,capture_output=True,timeout=45).returncode==2 and not restored.exists()
        wrong=backup.copy();wrong[wrong.index("--output-dir")+1]=str(actual/"never-write")
        assert subprocess.run(wrong,capture_output=True,timeout=45).returncode==2 and not (actual/"never-write").exists()
        out=json.loads(subprocess.run(backup,capture_output=True,check=True,timeout=90).stdout)
        assert all(row["isolated_restore_verified"] for row in out["stores"].values()) and not out["active_generation_changes"]
        assert digest((restored/"recovery-receipt.json").read_bytes())==out["receipt_sha256"]
        assert all((restored/(name+".lfcb")).read_bytes().startswith(b"LFCB1") for name in ("staff","reg","website"))
        assert subprocess.run(backup,capture_output=True,timeout=45).returncode==2
        verify=inspect.copy();verify[verify.index("database-lab-inspect")]="database-lab-recovery-verify"
        verify += ["--backup-key",str(key),"--expected-backup-key-sha256",digest(key.read_bytes()),
                   "--proof-dir",str(restored),"--expected-recovery-receipt-sha256",out["receipt_sha256"]]
        proof_before={p:digest(p.read_bytes()) for p in restored.rglob("*") if p.is_file()}
        recovered=json.loads(subprocess.run(verify,capture_output=True,check=True,timeout=90).stdout)
        assert recovered["status"]=="verified-existing-independent-test-recovery" and recovered["read_only"]
        assert not recovered["operations_enabled"] and not recovered["active_generation_changes"]
        assert all(row["encrypted_snapshot_verified"] and row["isolated_restore_content_verified"] and row["backup_age_seconds"]>=0 for row in recovered["stores"].values())
        assert all(v not in json.dumps(recovered) for v in (str(restored),str(key),out["receipt_sha256"]))
        for flag in ("--expected-recovery-receipt-sha256","--expected-backup-key-sha256","--expected-current-manifest-sha256","--expected-receipt-sha256"):
            wrong=verify.copy();wrong[wrong.index(flag)+1]="0"*64
            assert subprocess.run(wrong,capture_output=True,timeout=45).returncode==2
        with _locked(s.host/"connected-session.lock"):
            assert subprocess.run(verify,capture_output=True,timeout=45).returncode==2
        # Exact independently pinned recovery receipt cannot authorize substituted
        # encrypted bytes, context, restored content, extra WAL, or overlapping lab.
        for name in ("staff.lfcb","staff-context.json","recovery-receipt.json"):
            path=restored/name;raw=path.read_bytes();path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
            try:assert subprocess.run(verify,capture_output=True,timeout=45).returncode==2
            finally:path.write_bytes(raw)
        restore_db=restored/"staff-restore"/"staff.sqlite3";raw=restore_db.read_bytes()
        with sqlite3.connect(restore_db) as db:db.execute("DELETE FROM lfc_schema_migrations WHERE number=1")
        try:assert subprocess.run(verify,capture_output=True,timeout=45).returncode==2
        finally:restore_db.write_bytes(raw)
        sidecar=restore_db.with_suffix(".sqlite3-wal");sidecar.write_bytes(b"unexpected")
        try:assert subprocess.run(verify,capture_output=True,timeout=45).returncode==2
        finally:sidecar.unlink()
        wrong=verify.copy();wrong[wrong.index("--proof-dir")+1]=str(actual)
        assert subprocess.run(wrong,capture_output=True,timeout=45).returncode==2
        assert proof_before=={p:digest(p.read_bytes()) for p in restored.rglob("*") if p.is_file()}
        assert json.loads(subprocess.run(verify,capture_output=True,check=True,timeout=90).stdout)["read_only"]
        print("PASS: read-only existing recovery re-verification; exact receipt/key, tampered ciphertext/context/restore/sidecar, busy and overlap denied; no new snapshot or restore",flush=True)
        historical=parent/"reviewed-recovery-report.json"
        report_export=verify.copy();report_export[report_export.index("database-lab-recovery-verify")]="database-lab-recovery-report-export"
        report_export += ["--output-report",str(historical),"--confirm-reviewed-test-recovery-report"]
        result_report=json.loads(subprocess.run(report_export,capture_output=True,check=True,timeout=90).stdout)
        report_raw=historical.read_bytes();report_pin=digest(report_raw)
        assert result_report["report_sha256"]==report_pin and result_report["report"]["historical_only"]
        assert not result_report["report"]["live_proof_rechecked"] and not result_report["report"]["active_store_backup_verified"]
        assert historical.stat().st_mode&0o777==0o600
        assert all(v not in report_raw.decode() for v in (str(key),str(actual),str(restored),out["receipt_sha256"]))
        assert subprocess.run(report_export,capture_output=True,timeout=45).returncode==2 and historical.read_bytes()==report_raw
        report_read=base.copy();report_read[report_read.index("database-lab-preview")]="database-lab-recovery-report-read"
        report_read += ["--report",str(historical),"--expected-report-sha256",report_pin]
        # Historical read must not require actual lab, recovery proof or private backup key.
        moved=[(item,item.with_suffix(".saved")) for item in (key,actual,restored)]
        for item,away in moved:item.rename(away)
        try:
            observed=json.loads(subprocess.run(report_read,capture_output=True,check=True,timeout=45).stdout)
            assert observed["historical_only"] and observed["read_only"] and not observed["live_proof_rechecked"]
            assert all(row["backup_age_seconds"]>=row["backup_age_at_verification_seconds"] for row in observed["stores"].values())
        finally:
            for item,away in moved:away.rename(item)
        wrong=report_read.copy();wrong[wrong.index("--expected-report-sha256")+1]="0"*64
        assert subprocess.run(wrong,capture_output=True,timeout=45).returncode==2
        with _locked(s.host/"connected-session.lock"):
            assert subprocess.run(report_read,capture_output=True,timeout=45).returncode==2
        assert historical.read_bytes()==report_raw and proof_before=={p:digest(p.read_bytes()) for p in restored.rglob("*") if p.is_file()}
        print("PASS: independently reviewed historical maintenance report; no key, lab or proof access on read, stale/current and busy controls, immutable evidence",flush=True)
        changed=parent/"changed-lab";shutil.copytree(actual,changed)
        with sqlite3.connect(changed/"staff"/"staff.sqlite3") as db:db.execute("PRAGMA user_version=12345")
        wrong=inspect.copy();wrong[wrong.index("--lab-dir")+1]=str(changed)
        assert subprocess.run(wrong,capture_output=True,timeout=45).returncode==2
        assert saved=={p:digest(p.read_bytes()) for p in saved}
        print("PASS: receipt-bound read-only exact lab inspection and encrypted isolated restore; tampered source/key, wrong receipt, overlap/existing denied",flush=True)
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
