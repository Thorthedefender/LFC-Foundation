"""Revalidate an existing independent TEST lab recovery proof without restoring again."""
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from time import time
import sqlite3

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.recovery.backup import BackupContext
from lfc_foundation.values import decode_canonical,encode_canonical,parse_timestamp
from bench_update.migration_preview import LIMIT
from bench_update.operator_status import _root
from bench_update.persistent_runtime import private_read
from database_lab import need
from database_lab_recovery import _verified,_disjoint,_image_rows
from owner_status_relay import _exact,HEX


def _read_existing(proof,name,row,result,source_image,key,now):
    context_raw=private_read(proof,name+"-context.json",4096)
    val=decode_canonical(context_raw)
    # Exact existing format; owner, version and schema independently pinned by
    # the verified source lab. No untrusted path or SQL is accepted.
    need(type(val) is dict and set(val)=={"owner","snapshot_id","created_at","version","schema_sha256","profile"})
    context=BackupContext(**val)
    need(context_raw==encode_canonical(asdict(context)) and (context.owner,context.version,context.schema_sha256)==
         (row["owner"],row["service_version"],row["schema_sha256"]))
    created=int(parse_timestamp(context.created_at).timestamp())
    need(0<created<=now)
    payload=private_read(proof,name+".lfcb",LIMIT+33)
    need(33<len(payload)<=LIMIT+33 and payload[:5]==b"LFCB1" and
         sha256(payload).hexdigest()==result["encrypted_snapshot_sha256"])
    image=AESGCM(key).decrypt(payload[5:17],payload[17:],context.aad())
    need(image==source_image)
    restore=_root(proof/(name+"-restore"))
    # Do not open SQLite on disk. An unexpected journal or WAL is not a
    # completed isolated restore; reject rather than replay or create files.
    filename=name+".sqlite3"
    need(set(p.name for p in restore.iterdir())=={filename})
    restored=private_read(restore,filename,LIMIT)
    need(100<=len(restored)<=LIMIT and
         _image_rows(image,row["owner"],row["schema_sha256"])==_image_rows(restored,row["owner"],row["schema_sha256"]))
    return created,context.snapshot_id,*(sha256(raw).digest() for raw in (context_raw,payload,restored))


def verify_recovery(profile_path,profile_sha,host_sha,expected,plan_sha,receipt_sha,lab_dir,*,key_path,key_sha,proof_dir,proof_sha,clock=time):
    """Approve nothing; report the age and verified existing test evidence only."""
    try:
        return _verify_recovery(profile_path,profile_sha,host_sha,expected,plan_sha,receipt_sha,lab_dir,
                                key_path=key_path,key_sha=key_sha,proof_dir=proof_dir,proof_sha=proof_sha,clock=clock)
    except (OSError,ValueError,KeyError,TypeError,RuntimeError,sqlite3.Error,InvalidTag,OverflowError):
        raise ReleaseError("Existing independent TEST recovery proof denied") from None


def _verify_recovery(profile_path,profile_sha,host_sha,expected,plan_sha,receipt_sha,lab_dir,*,key_path,key_sha,proof_dir,proof_sha,clock=time):
    now=int(clock());need(now>0)
    with _verified(profile_path,profile_sha,host_sha,expected,plan_sha,receipt_sha,lab_dir,clock) as (lab,protected,rows,images):
        key_path=Path(key_path).absolute();key=_exact(key_path,key_sha,32,private=True);need(len(key)==32)
        proof=_root(proof_dir);_disjoint(key_path,(*protected,lab,proof));_disjoint(proof,(*protected,lab))
        identity=proof.stat();present={p.name for p in proof.iterdir()}
        expected_files={"recovery-receipt.json"}|{name+suffix for name in rows for suffix in ("-context.json",".lfcb","-restore")}
        need(present==expected_files)
        receipt_raw=_exact(proof/"recovery-receipt.json",proof_sha,16384,private=True)
        receipt=decode_canonical(receipt_raw)
        fields={"schema_version":1,"profile":"test","status":"verified-independent-test-backup-restore",
                "source_receipt_sha256":receipt_sha,"source_plan_sha256":plan_sha,
                "active_generation_changes":False,"production_authorized":False}
        need(type(receipt) is dict and set(receipt)==set(fields)|{"stores"} and
             all(type(receipt[k]) is type(v) and receipt[k]==v for k,v in fields.items()) and
             type(receipt["stores"]) is dict and set(receipt["stores"])==set(rows))
        checked={}
        for name,row in rows.items():
            result=receipt["stores"][name]
            need(type(result) is dict and set(result)=={"owner","encrypted_snapshot_sha256","isolated_restore_verified"} and
                 result["owner"]==row["owner"] and result["isolated_restore_verified"] is True and
                 type(result["encrypted_snapshot_sha256"]) is str and HEX.fullmatch(result["encrypted_snapshot_sha256"]))
            checked[name]=_read_existing(proof,name,row,result,images[name],key,now)
        need(len({v[1] for v in checked.values()})==len(rows))
        # Recheck exact proof, key, directory and each file's bytes after
        # the read window; _verified separately rechecks lab/host continuity.
        again=_root(proof).stat()
        need((identity.st_dev,identity.st_ino)==(again.st_dev,again.st_ino) and
             {p.name for p in proof.iterdir()}==expected_files and
             _exact(proof/"recovery-receipt.json",proof_sha,16384,private=True)==receipt_raw and
             _exact(key_path,key_sha,32,private=True)==key)
        for name,(_,_,context,payload,restored) in checked.items():
            restore=_root(proof/(name+"-restore"));filename=name+".sqlite3"
            need(sha256(private_read(proof,name+"-context.json",4096)).digest()==context and
                 sha256(private_read(proof,name+".lfcb",LIMIT+33)).digest()==payload and
                 {p.name for p in restore.iterdir()}=={filename} and
                 sha256(private_read(restore,filename,LIMIT)).digest()==restored)
        selected={name:{"owner":row["owner"],"service_version":row["service_version"],
                       "backup_age_seconds":now-checked[name][0],"encrypted_snapshot_verified":True,
                       "isolated_restore_content_verified":True} for name,row in rows.items()}
    return {"schema_version":1,"profile":"test","status":"verified-existing-independent-test-recovery",
            "observed_at":now,"stores":selected,"read_only":True,"active_generation_changes":False,
            "operations_enabled":False,"production_authorized":False}
