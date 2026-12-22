import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from lfc_foundation.data import DataError,LocalStore,StoreConfig


@unittest.skipUnless(os.name=="posix" and hasattr(os,"O_NOFOLLOW"),"POSIX local store adapter")
class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
    def tearDown(self):self.temp.cleanup()
    def open(self,owner="LFC-Reg-System",profile="test"):return LocalStore(StoreConfig(self.root,owner,profile))

    def test_owning_store_isolation_and_pragma(self):
        with self.open() as reg,self.open("LFC-Staff-System") as staff:
            self.assertNotEqual(reg.path,staff.path)
            with reg.transaction() as c:c.execute("CREATE TABLE attendee(id TEXT)")
            with staff.transaction() as c:c.execute("CREATE TABLE staff(id TEXT)")
            with self.assertRaises(sqlite3.Error):reg.connection.execute("SELECT * FROM staff")
            with self.assertRaises(sqlite3.Error):staff.connection.execute("ATTACH DATABASE ? AS reg",(str(reg.path),))
            with self.assertRaises(sqlite3.Error):reg.connection.execute("PRAGMA foreign_keys=OFF")
            self.assertEqual(reg.connection.execute("PRAGMA foreign_keys").fetchone()[0],1)
        with self.open() as reopened:self.assertIsNotNone(reopened.connection.execute("SELECT * FROM attendee").fetchall())

    def test_wrong_owner_or_profile(self):
        with self.open() as a:path=a.path
        with self.open("LFC-Staff-System") as b:other=b.path
        shutil.copyfile(path,other)
        with self.assertRaises(DataError) as e:self.open("LFC-Staff-System")
        self.assertEqual(e.exception.code,"STORE_OWNER")
        with self.assertRaises(DataError):self.open(profile="local")
        with self.assertRaises(DataError):StoreConfig(self.root,"LFC-Foundation","test")
        with self.assertRaises(DataError):StoreConfig(self.root,"LFC-Staff-System","production")

    def test_unidentified_and_file_permissions(self):
        path=self.root/"reg.sqlite3";db=sqlite3.connect(path)
        db.execute("CREATE TABLE foreign_data(id TEXT)");db.close();path.chmod(0o600)
        with self.assertRaises(DataError) as e:self.open()
        self.assertEqual(e.exception.code,"STORE_OWNER")
        path.chmod(0o644)
        with self.assertRaises(DataError):self.open()

    def test_symlink(self):
        other=self.root/"other";other.write_bytes(b"fixture")
        (self.root/"reg.sqlite3").symlink_to(other)
        with self.assertRaises(DataError):self.open()

    def test_transaction_rollback_and_nested(self):
        with self.open() as store:
            with store.transaction() as c:c.execute("CREATE TABLE fixture(id INTEGER PRIMARY KEY)")
            with self.assertRaises(DataError):
                with store.transaction() as c:
                    c.execute("INSERT INTO fixture VALUES(1)")
                    raise RuntimeError("SYNTHETIC-SECRET")
            self.assertEqual(store.connection.execute("SELECT count(*) FROM fixture").fetchone()[0],0)
            with store.transaction():
                with self.assertRaises(DataError):
                    with store.transaction():pass
            with store.transaction() as c:c.execute("INSERT INTO fixture VALUES(1)")
            self.assertEqual(store.connection.execute("SELECT count(*) FROM fixture").fetchone()[0],1)

    def test_callback_breaks_boundary(self):
        with self.open() as store:
            with store.transaction() as c:c.execute("CREATE TABLE fixture(id INTEGER PRIMARY KEY)")
            with self.assertRaises(DataError) as e:
                with store.transaction() as c:
                    c.execute("INSERT INTO fixture VALUES(1)")
                    c.commit();raise RuntimeError("after commit")
            self.assertEqual(e.exception.code,"OUTCOME_UNKNOWN")
