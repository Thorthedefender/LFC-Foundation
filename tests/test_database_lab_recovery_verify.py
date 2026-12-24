"""Read-only re-verification of exact isolated synthetic TEST recovery evidence."""
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime,timezone
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import sqlite3,sys,unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator")]
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from lfc_foundation.recovery.backup import BackupContext,restore_snapshot
from lfc_foundation.recovery.health import schema_digest
from lfc_foundation.security import SecretValue
from lfc_foundation.values import format_timestamp,new_id,encode_canonical,decode_canonical
from lfc_foundation.ecosystem.manifest import ReleaseError
import database_lab_recovery_verify as check

def digest(raw):return sha256(raw).hexdigest()

def private(path,raw):
    path.write_bytes(raw);path.chmod(0o600)

class RecoveryProofTests(unittest.TestCase):
    def setUp(self):
        self.temp=TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.proof=self.root/"proof";self.proof.mkdir(mode=0o700)
        self.lab=self.root/"lab";self.lab.mkdir(mode=0o700)
        self.key_path=self.root/"key";self.key=bytes(range(32));private(self.key_path,self.key)
        self.rows={};self.images={};entries={}
        self.now=1798140000
        for i,(name,owner) in enumerate((("staff","LFC-Staff-System"),("reg","LFC-Reg-System"),("website","LFC-Website")),1):
            with sqlite3.connect(":memory:") as db:
                db.executescript("CREATE TABLE lfc_store_identity(singleton INTEGER PRIMARY KEY,owner TEXT,profile TEXT);"
                  "CREATE TABLE lfc_schema_migrations(number INTEGER PRIMARY KEY,applied TEXT);"
                  "CREATE TABLE synthetic(id INTEGER PRIMARY KEY,value TEXT);")
                db.execute("INSERT INTO lfc_store_identity VALUES(1,?,'test')",(owner,));db.execute("INSERT INTO lfc_schema_migrations VALUES(1,'test')")
                db.commit();raw=db.serialize();schema=schema_digest(db)
            context=BackupContext(owner,new_id(),format_timestamp(datetime.fromtimestamp(self.now-i,timezone.utc)),"0.1.0-dev.1",schema)
            nonce=bytes([i])*12
            encrypted=b"LFCB1"+nonce+AESGCM(self.key).encrypt(nonce,raw,context.aad())
            private(self.proof/(name+".lfcb"),encrypted)
            private(self.proof/(name+"-context.json"),encode_canonical(asdict(context)))
            restore_snapshot(encrypted,context,SecretValue(self.key),self.proof/(name+"-restore"))
            self.rows[name]={"owner":owner,"service_version":context.version,"schema_sha256":schema}
            self.images[name]=raw;entries[name]={"owner":owner,"encrypted_snapshot_sha256":digest(encrypted),"isolated_restore_verified":True}
        self.plan="a"*64;self.source="b"*64
        self.receipt=self.proof/"recovery-receipt.json"
        private(self.receipt,encode_canonical({"schema_version":1,"profile":"test","status":"verified-independent-test-backup-restore",
          "source_receipt_sha256":self.source,"source_plan_sha256":self.plan,"stores":entries,"active_generation_changes":False,"production_authorized":False}))
        self.pin=digest(self.receipt.read_bytes())
        @contextmanager
        def source(*args):
            yield self.lab,(),self.rows,self.images
        self.patched=patch.object(check,"_verified",side_effect=source);self.patched.start();self.addCleanup(self.patched.stop)

    def verify(self,**overrides):
        options={"key_path":self.key_path,"key_sha":digest(self.key),"proof_dir":self.proof,"proof_sha":self.pin,"clock":lambda:self.now}
        options.update(overrides)
        return check.verify_recovery("profile","1"*64,"2"*64,"3"*64,self.plan,self.source,self.lab,**options)

    def snapshot(self):
        return {str(p.relative_to(self.proof)):(p.stat().st_mode,p.read_bytes()) for p in self.proof.rglob("*") if p.is_file()}

    def test_actual_existing_proof_no_writes_minimized(self):
        before=self.snapshot();result=self.verify()
        self.assertEqual(before,self.snapshot());self.assertTrue(result["read_only"]);self.assertFalse(result["operations_enabled"])
        self.assertEqual([r["backup_age_seconds"] for r in result["stores"].values()],[1,2,3])
        self.assertNotIn("sha256",str(result));self.assertNotIn(str(self.proof),str(result))
        self.assertTrue(all(r["isolated_restore_content_verified"] for r in result["stores"].values()))

    def test_wrong_receipt_key_clock_or_overlap(self):
        for args in ({"proof_sha":"0"*64},{"key_sha":"0"*64},{"proof_dir":self.lab},{"clock":lambda:self.now-10}):
            with self.subTest(args=args),self.assertRaises(ReleaseError):self.verify(**args)
        wrong=self.root/"wrong-key";private(wrong,b"x"*32)
        with self.assertRaises(ReleaseError):self.verify(key_path=wrong,key_sha=digest(wrong.read_bytes()))

    def test_changed_encrypted_or_context_rejected(self):
        for name in ("staff.lfcb","staff-context.json"):
            p=self.proof/name;raw=p.read_bytes()
            private(p,raw[:-1]+bytes([raw[-1]^1]))
            with self.assertRaises(ReleaseError):self.verify()
            private(p,raw)
        self.assertTrue(self.verify()["read_only"])

    def test_matching_ciphertext_hash_without_authentication_denied(self):
        p=self.proof/"staff.lfcb";raw=p.read_bytes();changed=raw[:-1]+bytes([raw[-1]^1]);private(p,changed)
        receipt=decode_canonical(self.receipt.read_bytes());receipt["stores"]["staff"]["encrypted_snapshot_sha256"]=digest(changed)
        new=encode_canonical(receipt);private(self.receipt,new)
        with self.assertRaises(ReleaseError):self.verify(proof_sha=digest(new))

    def test_restored_rows_or_extra_file_denied(self):
        db_path=self.proof/"staff-restore"/"staff.sqlite3"
        with sqlite3.connect(db_path) as db:db.execute("INSERT INTO synthetic VALUES(1,'modified')")
        with self.assertRaises(ReleaseError):self.verify()
        with sqlite3.connect(db_path) as db:db.execute("DELETE FROM synthetic")
        self.assertTrue(self.verify()["read_only"])
        extra=db_path.with_suffix(".sqlite3-wal");private(extra,b"x")
        with self.assertRaises(ReleaseError):self.verify()

    def test_symlink_and_unsafe_proof_dir_denied(self):
        alias=self.root/"linked";alias.symlink_to(self.proof,target_is_directory=True)
        with self.assertRaises(ReleaseError):self.verify(proof_dir=alias)
        self.proof.chmod(0o775)
        with self.assertRaises(ReleaseError):self.verify()

    def test_valid_other_ciphertext_not_source_image(self):
        path=self.proof/"staff.lfcb";context=BackupContext(**decode_canonical((self.proof/"staff-context.json").read_bytes()))
        nonce=b"another-test"
        changed=b"LFCB1"+nonce+AESGCM(self.key).encrypt(nonce,self.images["reg"],context.aad())
        private(path,changed)
        receipt=decode_canonical(self.receipt.read_bytes());receipt["stores"]["staff"]["encrypted_snapshot_sha256"]=digest(changed)
        new=encode_canonical(receipt);private(self.receipt,new)
        with self.assertRaises(ReleaseError):self.verify(proof_sha=digest(new))

    def test_exact_rehashed_receipt_still_requires_original_plan_and_source(self):
        original=decode_canonical(self.receipt.read_bytes())
        for field in ("source_receipt_sha256","source_plan_sha256"):
            changed=dict(original);changed[field]="c"*64;raw=encode_canonical(changed);private(self.receipt,raw)
            with self.subTest(field=field),self.assertRaises(ReleaseError):self.verify(proof_sha=digest(raw))
