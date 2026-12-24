"""Exact fixed store inventory; no row/path exposure or changed snapshot."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import sys,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts")]
from bench_update.generation_store_inventory import inventory,OWNERS
from bench_update.migration_preview import _snapshot
from lfc_foundation.data import LocalStore,StoreConfig,Migration,MigrationRunner
from lfc_foundation.recovery.health import schema_digest
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.values import encode_canonical

class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp=TemporaryDirectory();self.root=Path(self.temp.name);self.schemas={}
        for name,owner in OWNERS.items():
            directory=self.root/name;directory.mkdir(mode=0o700)
            with LocalStore(StoreConfig(directory,owner,"test")) as store:
                MigrationRunner(store).apply((Migration(1,"Synthetic metadata",("CREATE TABLE fixture (id TEXT)",)),))
                with store.transaction() as tx:tx.execute("INSERT INTO fixture VALUES(?)",("private synthetic record",))
                self.schemas[name]=schema_digest(store.connection)
        self.marker=self.root/"runtime-marker.json"
        self.marker.write_bytes(encode_canonical({"schemas":self.schemas}));self.marker.chmod(0o600)
        self.continuity=sha256(encode_canonical({n:[self.schemas[n],sha256(_snapshot(self.root,n,o,self.schemas[n])).hexdigest()] for n,o in OWNERS.items()})).hexdigest()
    def tearDown(self):self.temp.cleanup()
    def images(self):return {n:(self.root/n/(n+".sqlite3")).read_bytes() for n in OWNERS}
    def test_exact_bounded_projection(self):
        before=self.images()
        result=inventory(self.root,self.continuity)
        self.assertEqual(set(result),set(OWNERS))
        self.assertTrue(all(r["owner"]==OWNERS[n] and r["integrity"]=="verified" and r["applied_migrations"]==1 and r["latest_migration"]==1 and 100<=r["snapshot_bytes"]<=16*1024*1024 for n,r in result.items()))
        self.assertNotIn("private synthetic record",str(result))
        self.assertNotIn(str(self.root),str(result))
        self.assertEqual(self.images(),before)
    def test_wrong_continuity_and_schema_denied(self):
        with self.assertRaises(ReleaseError):inventory(self.root,"0"*64)
        self.marker.write_bytes(encode_canonical({"schemas":{**self.schemas,"staff":"0"*64}}))
        with self.assertRaises(ReleaseError):inventory(self.root,self.continuity)
    def test_valid_schema_but_changed_row_denied(self):
        with LocalStore(StoreConfig(self.root/"staff",OWNERS["staff"],"test")) as store:
            with store.transaction() as tx:tx.execute("INSERT INTO fixture VALUES(?)",("changed",))
        with self.assertRaises(ReleaseError):inventory(self.root,self.continuity)

if __name__=="__main__":unittest.main()
