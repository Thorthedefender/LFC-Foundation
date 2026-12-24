"""Local reviewed historical TEST maintenance report; no key or live proof on read."""
from hashlib import sha256
from pathlib import Path
from time import time
import re

from lfc_foundation.ecosystem.engine import write_new,sync_dir
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.values import decode_canonical,encode_canonical
from bench_update.operator_status import _locked,_root
from bench_update.persistent_runtime import private_read
from database_lab import _profile,_current,need
from database_lab_recovery import _disjoint
from database_lab_recovery_verify import verify_recovery
from bench_profile import profile_digest
from owner_status_relay import _exact,HEX

OWNERS={"staff":"LFC-Staff-System","reg":"LFC-Reg-System","website":"LFC-Website"}
VERSION=re.compile(r"0\.1\.0-dev\.(0|[1-9][0-9]{0,5})")
MAX_EPOCH=253402300799
REPORT_FIELDS={"schema_version","profile","status","profile_sha256","host_binding_sha256",
               "current_manifest_sha256","current_sequence","observed_at","stores",
               "historical_only","live_proof_rechecked","operations_enabled","production_authorized"}


def _epoch(value):
    need(type(value) is int and 0<value<=MAX_EPOCH)
    return value


def _rows(verified):
    flags={"schema_version":1,"profile":"test","status":"verified-existing-independent-test-recovery",
           "read_only":True,"active_generation_changes":False,"operations_enabled":False,"production_authorized":False}
    need(type(verified) is dict and set(verified)==set(flags)|{"observed_at","stores"} and
         all(type(verified[k]) is type(v) and verified[k]==v for k,v in flags.items()))
    observed=_epoch(verified["observed_at"]);rows=verified["stores"]
    need(type(rows) is dict and set(rows)==set(OWNERS))
    out={}
    for name,owner in OWNERS.items():
        row=rows[name]
        need(type(row) is dict and set(row)=={"owner","service_version","backup_age_seconds","encrypted_snapshot_verified","isolated_restore_content_verified"}
             and row["owner"]==owner and type(row["service_version"]) is str and VERSION.fullmatch(row["service_version"])
             and row["encrypted_snapshot_verified"] is True and row["isolated_restore_content_verified"] is True
             and type(row["backup_age_seconds"]) is int and 0<=row["backup_age_seconds"]<observed)
        out[name]={"owner":owner,"service_version":row["service_version"],
                   "backup_created_at":observed-row["backup_age_seconds"]}
    return observed,out


def _project(record,profile_sha,host_sha,expected,sequence,now):
    need(type(record) is dict and set(record)==REPORT_FIELDS and type(record["schema_version"]) is int
         and record["schema_version"]==1 and record["profile"]=="test"
         and record["status"]=="historical-independent-test-recovery-report"
         and record["historical_only"] is True and record["live_proof_rechecked"] is False
         and record["operations_enabled"] is False and record["production_authorized"] is False
         and all(type(v) is str and HEX.fullmatch(v) for v in (profile_sha,host_sha,expected))
         and (record["profile_sha256"],record["host_binding_sha256"],record["current_manifest_sha256"])==(profile_sha,host_sha,expected)
         and type(record["current_sequence"]) is int and type(sequence) is int and 1<=sequence<=2147483647 and record["current_sequence"]==sequence)
    observed=_epoch(record["observed_at"]);now=_epoch(now);need(observed<=now)
    rows=record["stores"];need(type(rows) is dict and set(rows)==set(OWNERS))
    visible={}
    for name,owner in OWNERS.items():
        row=rows[name];need(type(row) is dict and set(row)=={"owner","service_version","backup_created_at"}
                            and row["owner"]==owner and type(row["service_version"]) is str and VERSION.fullmatch(row["service_version"]))
        created=_epoch(row["backup_created_at"]);need(created<=observed)
        visible[name]={"owner":owner,"service_version":row["service_version"],
                       "backup_created_at":created,"backup_age_seconds":now-created,
                       "backup_age_at_verification_seconds":observed-created,
                       "encrypted_snapshot_verified_at_observation":True,"isolated_restore_content_verified_at_observation":True}
    return {"schema_version":1,"profile":"test","status":record["status"],"current_sequence":sequence,
            "observed_at":observed,"report_age_seconds":now-observed,"stores":visible,"historical_only":True,
            "live_proof_rechecked":False,"active_store_backup_verified":False,"read_only":True,
            "operations_enabled":False,"production_authorized":False}


def export(profile_path,profile_sha,host_sha,expected,plan_sha,receipt_sha,lab_dir,*,key_path,key_sha,
           proof_dir,proof_sha,output,clock=time):
    """Create one exclusive local historical report after actual fresh verification."""
    try:
        return _export(profile_path,profile_sha,host_sha,expected,plan_sha,receipt_sha,lab_dir,
                       key_path=key_path,key_sha=key_sha,proof_dir=proof_dir,proof_sha=proof_sha,output=output,clock=clock)
    except (OSError,ValueError,KeyError,TypeError,RuntimeError,OverflowError):
        raise ReleaseError("Reviewed historical TEST recovery report export denied") from None


def _export(profile_path,profile_sha,host_sha,expected,plan_sha,receipt_sha,lab_dir,*,key_path,key_sha,
            proof_dir,proof_sha,output,clock):
    path,profile,public,root,host,cache,marker=_profile(profile_path,profile_sha,host_sha)
    output=Path(output).absolute();parent=_root(output.parent)
    lab,proof=_root(lab_dir),_root(proof_dir);key_path=Path(key_path).absolute()
    protected=(root,path.parent,profile.baseline,profile.trusted,profile.cert,profile.key,lab,proof,key_path)
    need(output.parent==parent);_disjoint(output,protected)
    need(not output.exists() and not output.is_symlink())
    verified=verify_recovery(profile_path,profile_sha,host_sha,expected,plan_sha,receipt_sha,lab,
                             key_path=key_path,key_sha=key_sha,proof_dir=proof,proof_sha=proof_sha,clock=clock)
    observed,rows=_rows(verified)
    with _locked(host/"connected-session.lock"),_locked(host/"update.lock"):
        journal,release,manifest,state=_current(profile,public,host,cache,marker,expected,clock)
        before=private_read(host,"state.json",8192)
        record={"schema_version":1,"profile":"test","status":"historical-independent-test-recovery-report",
                "profile_sha256":profile_sha,"host_binding_sha256":host_sha,"current_manifest_sha256":expected,
                "current_sequence":manifest["sequence"],"observed_at":observed,"stores":rows,
                "historical_only":True,"live_proof_rechecked":False,"operations_enabled":False,"production_authorized":False}
        result=_project(record,profile_sha,host_sha,expected,manifest["sequence"],int(clock()))
        need(profile_digest(path)==profile_sha and _exact(profile.trusted,profile.trusted_sha,32)==public and
             private_read(host,"host-binding.json",4096)==marker and private_read(host,"state.json",8192)==before and
             journal._existing(state["current"])==(release,manifest))
        raw=encode_canonical(record);write_new(output,raw);sync_dir(parent)
        report_sha=sha256(raw).hexdigest();need(_exact(output,report_sha,8192,private=True)==raw)
    return {"status":"reviewed-historical-test-recovery-report-exported","report_sha256":report_sha,"report":result}


def read(profile_path,profile_sha,host_sha,expected,report_path,report_sha,*,clock=time):
    """Read only an independently pinned historical report, not the lab, proof or backup key."""
    try:
        return _read(profile_path,profile_sha,host_sha,expected,report_path,report_sha,clock=clock)
    except (OSError,ValueError,KeyError,TypeError,RuntimeError,OverflowError):
        raise ReleaseError("Reviewed historical TEST recovery report read denied") from None


def _read(profile_path,profile_sha,host_sha,expected,report_path,report_sha,*,clock):
    path,profile,public,root,host,cache,marker=_profile(profile_path,profile_sha,host_sha)
    report_path=Path(report_path).absolute();_root(report_path.parent)
    _disjoint(report_path,(root,path.parent,profile.baseline,profile.trusted,profile.cert,profile.key))
    raw=_exact(report_path,report_sha,8192,private=True);record=decode_canonical(raw)
    with _locked(host/"connected-session.lock"),_locked(host/"update.lock"):
        journal,release,manifest,state=_current(profile,public,host,cache,marker,expected,clock)
        before=private_read(host,"state.json",8192)
        result=_project(record,profile_sha,host_sha,expected,manifest["sequence"],int(clock()))
        need(profile_digest(path)==profile_sha and _exact(profile.trusted,profile.trusted_sha,32)==public and
             private_read(host,"host-binding.json",4096)==marker and private_read(host,"state.json",8192)==before and
             journal._existing(state["current"])==(release,manifest) and _exact(report_path,report_sha,8192,private=True)==raw)
    return result
