from dataclasses import replace
from pathlib import Path
import os
import tempfile
import unittest

from lfc_foundation.data import LocalStore, StoreConfig
from lfc_foundation.recovery import BackupContext, encrypt_snapshot, restore_snapshot, schema_digest, store_health, write_encrypted, RecoveryError
from lfc_foundation.security import SecretValue
from lfc_foundation.values import new_id
from lfc_foundation.version import VERSION


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = LocalStore(StoreConfig(self.root / "source", "LFC-Reg-System", "test"))
        self.addCleanup(self.source.close)
        with self.source.transaction() as db:
            db.execute("CREATE TABLE fixture(id INTEGER PRIMARY KEY, label TEXT)")
            db.execute("INSERT INTO fixture VALUES(1,'SYNTHETIC-PROTECTED')")
        self.key = SecretValue(os.urandom(32))
        self.context = BackupContext("LFC-Reg-System", new_id(), "2026-12-22T07:00:00.000Z",
                                     VERSION, schema_digest(self.source.connection))

    def backup(self):
        return encrypt_snapshot(self.source, self.context, self.key)

    def test_signed_scope_encrypted_snapshot_and_isolated_restore(self):
        raw = self.backup()
        self.assertNotIn(b"SYNTHETIC-PROTECTED", raw)
        self.assertNotEqual(raw, self.backup())
        path = self.root / "snapshot.lfcb"
        write_encrypted(path, raw)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with self.source.transaction() as db:
            db.execute("INSERT INTO fixture VALUES(2,'NEWER')")
        target = self.root / "restore"
        report = restore_snapshot(path.read_bytes(), self.context, self.key, target)
        self.assertTrue(report["ready"])
        self.assertFalse(report["promotion"])
        with LocalStore(StoreConfig(target, "LFC-Reg-System", "test")) as restored:
            self.assertEqual(restored.connection.execute("SELECT * FROM fixture").fetchall(), [(1, "SYNTHETIC-PROTECTED")])
        self.assertEqual(self.source.connection.execute("SELECT count(*) FROM fixture").fetchone()[0], 2)

    def test_tamper_key_context_and_overwrite_denied(self):
        raw = self.backup()
        target = self.root / "restore"
        for payload, context, key in [
            (raw[:-1] + bytes([raw[-1] ^ 1]), self.context, self.key),
            (raw, self.context, SecretValue(os.urandom(32))),
            (raw, replace(self.context, owner="LFC-Staff-System"), self.key),
            (raw, replace(self.context, schema_sha256="a" * 64), self.key),
        ]:
            with self.assertRaises(RecoveryError):
                restore_snapshot(payload, context, key, target)
            self.assertFalse(target.exists())
        restore_snapshot(raw, self.context, self.key, target)
        with self.assertRaises(RecoveryError):
            restore_snapshot(raw, self.context, self.key, target)
        path = self.root / "backup.lfc"
        write_encrypted(path, raw)
        with self.assertRaises(RecoveryError):
            write_encrypted(path, raw)

    def test_readiness_profile_schema_and_active_transaction(self):
        self.assertTrue(store_health(self.source, self.context.schema_sha256)["ready"])
        self.assertFalse(store_health(self.source, "a" * 64)["ready"])
        with self.source.transaction():
            self.assertEqual(store_health(self.source, self.context.schema_sha256)["code"], "TRANSACTION_ACTIVE")
            with self.assertRaises(RecoveryError):
                self.backup()
        with LocalStore(StoreConfig(self.root / "local", "LFC-Reg-System", "local")) as local:
            self.assertFalse(store_health(local, self.context.schema_sha256)["ready"])
            with self.assertRaises(RecoveryError):
                encrypt_snapshot(local, self.context, self.key)

    def test_schema_change_requires_new_context(self):
        with self.source.transaction() as db:
            db.execute("CREATE TABLE newer(id INTEGER)")
        with self.assertRaises(RecoveryError):
            self.backup()
