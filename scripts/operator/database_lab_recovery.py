"""Receipt-bound inspection and encrypted restore rehearsal of independent empty TEST labs only."""
from contextlib import contextmanager, closing
from dataclasses import asdict
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from time import time
import os, sqlite3, stat

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from lfc_foundation.ecosystem.engine import write_new, sync_dir
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.recovery.backup import BackupContext, restore_snapshot, write_encrypted
from lfc_foundation.recovery.health import verify_connection
from lfc_foundation.security import SecretValue
from lfc_foundation.values import decode_canonical, encode_canonical, format_timestamp, new_id
from bench_update.migration_preview import _connect, _image, _rows, LIMIT
from bench_update.operator_status import _locked, _private, _root
from bench_update.persistent_runtime import CONFIG, private_read
from database_lab import _profile, _current, need, preview
from bench_profile import profile_digest
from owner_status_relay import _exact, HEX
from owner_reports_relay import disjoint


def digest(raw):
    return sha256(raw).hexdigest()


def _disjoint(path, protected):
    need(all(disjoint(path, item) for item in protected))


def _projection(rows):
    return {n:{k:v for k,v in row.items() if k not in ("schema_sha256","snapshot_sha256")} for n,row in rows.items()}


def _read_store(lab, name, row):
    db=_root(lab/name)/(name+".sqlite3")
    info=_private(db, stat.S_ISREG)
    need(100<=info.st_size<=LIMIT)
    with _connect(db) as conn:
        verify_connection(conn,row["owner"],row["schema_sha256"])
        raw=_image(conn)
        count,first,latest=conn.execute("SELECT count(*),coalesce(min(number),0),coalesce(max(number),0) FROM lfc_schema_migrations").fetchone()
        need(len(raw)==row["snapshot_bytes"] and digest(raw)==row["snapshot_sha256"]
             and count==latest==row["applied_migrations"] and first==(1 if count else 0))
    return raw


@contextmanager
def _verified(profile_path,profile_sha,host_sha,expected,plan_sha,receipt_sha,lab,clock):
    review=preview(profile_path,profile_sha,host_sha,expected,clock=clock)
    need(review["plan_sha256"]==plan_sha)
    path,profile,key,root,host,cache,marker=_profile(profile_path,profile_sha,host_sha)
    lab=_root(lab)
    protected=(root,path.parent,profile.baseline,profile.trusted,profile.cert,profile.key)
    _disjoint(lab,protected)
    with _locked(host/"connected-session.lock"),_locked(host/"update.lock"),_locked(lab/"lab.lock"):
        journal,release,manifest,state=_current(profile,key,host,cache,marker,expected,clock)
        before=private_read(host,"state.json",8192)
        plan=_exact(lab/"creation-plan.json",plan_sha,16384,private=True)
        need(plan==encode_canonical(review["plan"]) and private_read(lab,"test-config.json",8192)==CONFIG)
        receipt_raw=_exact(lab/"creation-receipt.json",receipt_sha,16384,private=True)
        receipt=decode_canonical(receipt_raw)
        fields={"schema_version":2,"profile":"test","status":"created-independent-test-ownership-lab","plan_sha256":plan_sha,
                "current_sequence":manifest["sequence"],"existing_data_copied":False,"active_generation_changes":False,
                "operations_enabled":False,"production_authorized":False}
        need(type(receipt) is dict and set(receipt)==set(fields)|{"stores"}
             and all(type(receipt[k]) is type(v) and receipt[k]==v for k,v in fields.items()))
        rows=receipt["stores"];planned=review["plan"]["stores"]
        need(type(rows) is dict and set(rows)==set(planned))
        images={}
        for n,r in rows.items():
            need(type(r) is dict and set(r)=={"owner","service_version","integrity","schema_sha256","applied_migrations","snapshot_bytes","snapshot_sha256"}
                 and r["owner"]==planned[n]["owner"] and r["service_version"]==planned[n]["service_version"] and r["integrity"]=="verified"
                 and type(r["applied_migrations"]) is int and r["applied_migrations"]==planned[n]["expected_migration"]
                 and type(r["snapshot_bytes"]) is int and 100<=r["snapshot_bytes"]<=LIMIT
                 and all(type(r[k]) is str and HEX.fullmatch(r[k]) for k in ("schema_sha256","snapshot_sha256")))
            images[n]=_read_store(lab,n,r)
        yield lab,protected,rows,images
        need(profile_digest(path)==profile_sha and private_read(host,"state.json",8192)==before and private_read(host,"host-binding.json",4096)==marker
             and journal._existing(state["current"])==(release,manifest)
             and _exact(lab/"creation-plan.json",plan_sha,16384,private=True)==plan
             and _exact(lab/"creation-receipt.json",receipt_sha,16384,private=True)==receipt_raw)
        for n,r in rows.items():need(_read_store(lab,n,r)==images[n])


def inspect(*args,clock=time):
    try:return _inspect(*args,clock=clock)
    except (OSError,ValueError,KeyError,TypeError,RuntimeError,sqlite3.Error):
        raise ReleaseError("Receipt-bound TEST lab inspection denied") from None


def _inspect(*args,clock=time):
    with _verified(*args,clock) as (_,_,rows,_):
        return {"status":"verified-independent-test-database-lab","stores":_projection(rows),"read_only":True,"production_authorized":False}


def _image_rows(image, owner, schema):
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.deserialize(image);conn.execute("PRAGMA trusted_schema=OFF");verify_connection(conn,owner,schema)
        migrations=conn.execute("SELECT * FROM lfc_schema_migrations ORDER BY number").fetchall()
        return _rows(conn),migrations


def rehearse(*args,key_path,key_sha,output,clock=time):
    try:return _rehearse(*args,key_path=key_path,key_sha=key_sha,output=output,clock=clock)
    except (OSError,ValueError,KeyError,TypeError,RuntimeError,sqlite3.Error):
        raise ReleaseError("Independent TEST backup/restore denied; no new completion receipt") from None


def _rehearse(*args,key_path,key_sha,output,clock=time):
    with _verified(*args,clock) as (lab,protected,rows,images):
        key_path=Path(key_path).absolute();key_raw=_exact(key_path,key_sha,32,private=True);need(len(key_raw)==32)
        _disjoint(key_path,(*protected,lab))
        output=Path(output).absolute();need(_root(output.parent)==output.parent)
        _disjoint(output,(*protected,lab,key_path))
        output.mkdir(mode=0o700,exist_ok=False);sync_dir(output.parent)
        results={}
        for n,row in rows.items():
            context=BackupContext(row["owner"],new_id(),format_timestamp(datetime.fromtimestamp(int(clock()),timezone.utc)),row["service_version"],row["schema_sha256"])
            image=images[n];nonce=os.urandom(12)
            payload=b"LFCB1"+nonce+AESGCM(key_raw).encrypt(nonce,image,context.aad())
            backup=output/(n+".lfcb");write_encrypted(backup,payload)
            write_new(output/(n+"-context.json"),encode_canonical(asdict(context)))
            restored=output/(n+"-restore")
            report=restore_snapshot(private_read(output,backup.name,LIMIT+33),context,SecretValue(key_raw),restored)
            need(report["ready"] is True and report["promotion"] is False)
            target=_root(restored)/(n+".sqlite3");_private(target,stat.S_ISREG)
            with _connect(target) as conn:restored_image=_image(conn)
            need(_image_rows(image,row["owner"],row["schema_sha256"])==_image_rows(restored_image,row["owner"],row["schema_sha256"]))
            results[n]={"owner":row["owner"],"encrypted_snapshot_sha256":digest(payload),"isolated_restore_verified":True}
        need(_exact(key_path,key_sha,32,private=True)==key_raw)
    # Completion receipt only after post-operation re-verification.
    receipt={"schema_version":1,"profile":"test","status":"verified-independent-test-backup-restore","source_receipt_sha256":args[5],
             "source_plan_sha256":args[4],"stores":results,"active_generation_changes":False,"production_authorized":False}
    write_new(output/"recovery-receipt.json",encode_canonical(receipt));sync_dir(output)
    return {"status":receipt["status"],"receipt_sha256":digest(encode_canonical(receipt)),"stores":{n:{"owner":r["owner"],"isolated_restore_verified":True} for n,r in results.items()},"active_generation_changes":False,"production_authorized":False}
