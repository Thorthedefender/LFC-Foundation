import os
from pathlib import Path
import tempfile
import unittest
from lfc_foundation.data import DataError,LocalStore,StoreConfig,Migration,MigrationRunner

M1=Migration(1,"Initial fixture",("CREATE TABLE ticket(id TEXT PRIMARY KEY)",))
M2=Migration(2,"Add label",("ALTER TABLE ticket ADD COLUMN label TEXT","CREATE INDEX ticket_label ON ticket(label)"))


@unittest.skipUnless(os.name=="posix" and hasattr(os,"O_NOFOLLOW"),"POSIX local store adapter")
class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.store=LocalStore(StoreConfig(Path(self.temp.name),"LFC-Reg-System","test"))
        self.runner=MigrationRunner(self.store)
    def tearDown(self):self.store.close();self.temp.cleanup()

    def test_fresh_upgrade_repeat_and_checksum(self):
        self.assertEqual(self.runner.apply((M1,))["applied"],[1])
        with self.store.transaction() as c:c.execute("INSERT INTO ticket VALUES('synthetic')")
        self.assertEqual(self.runner.apply((M1,M2)),{"already_applied":1,"applied":[2],"current_version":2})
        self.assertEqual(self.runner.apply((M1,M2))["applied"],[])
        self.assertEqual(self.store.connection.execute("SELECT id,label FROM ticket").fetchall(),[("synthetic",None)])
        rows=self.store.connection.execute("SELECT number,checksum FROM lfc_schema_migrations ORDER BY number").fetchall()
        self.assertEqual(rows,[(1,M1.checksum()),(2,M2.checksum())])

    def test_immutable_plan_and_ahead(self):
        self.runner.apply((M1,M2))
        with self.assertRaises(DataError) as e:self.runner.apply((M1,))
        self.assertEqual(e.exception.code,"MIGRATION_AHEAD")
        changed=Migration(1,"Changed description",M1.statements)
        with self.assertRaises(DataError) as e:self.runner.apply((changed,M2))
        self.assertEqual(e.exception.code,"MIGRATION_DRIFT")
        with self.assertRaises(DataError):self.runner.apply((M2,))

    def test_pending_batch_rolls_back(self):
        self.runner.apply((M1,))
        broken=Migration(3,"Duplicate column",("ALTER TABLE ticket ADD COLUMN label TEXT",))
        with self.assertRaises(DataError):self.runner.apply((M1,M2,broken))
        self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_schema_migrations").fetchone()[0],1)
        names=[r[1] for r in self.store.connection.execute("PRAGMA table_info(ticket)")]
        self.assertEqual(names,["id"])
        self.assertEqual(self.runner.apply((M1,M2))["applied"],[2])

    def test_reject_destructive_ddl_and_reserved_names(self):
        for text in ("DROP TABLE ticket","DELETE FROM ticket","ATTACH DATABASE 'x' AS other",
                     "ALTER TABLE ticket RENAME TO other","CREATE TABLE lfc_store_identity(id TEXT)",
                     "CREATE INDEX idx ON lfc_schema_migrations(number)","CREATE TABLE sqlite_bad(id TEXT)",
                     "CREATE VIRTUAL TABLE x USING fts5(v)","PRAGMA writable_schema=ON"):
            with self.subTest(sql=text):
                with self.assertRaises(DataError):Migration(1,"Bad",(text,))

    def test_multiple_statements_fail_atomic(self):
        bad=Migration(1,"Must reject multi statement",("CREATE TABLE ticket(id TEXT); DROP TABLE ticket",))
        with self.assertRaises(DataError):self.runner.apply((bad,))
        exists=self.store.connection.execute("SELECT name FROM sqlite_master WHERE name='ticket'").fetchone()
        self.assertIsNone(exists)

    def test_backup_before_upgrade(self):
        self.runner.apply((M1,))
        with self.store.transaction() as c:c.execute("INSERT INTO ticket VALUES('synthetic')")
        import sqlite3
        backup=sqlite3.connect(":memory:")
        try:
            self.store.connection.backup(backup)
            self.runner.apply((M1,M2))
            self.assertEqual(backup.execute("SELECT * FROM ticket").fetchall(),[("synthetic",)])
            self.assertEqual(backup.execute("PRAGMA integrity_check").fetchone()[0],"ok")
        finally:backup.close()
