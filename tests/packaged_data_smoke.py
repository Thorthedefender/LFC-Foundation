import sys,tempfile
from pathlib import Path
if len(sys.argv)!=2:raise SystemExit("Expected package path.")
sys.path.insert(0,sys.argv[1])
from lfc_foundation.data import LocalStore,StoreConfig,Migration,MigrationRunner
with tempfile.TemporaryDirectory() as d:
    with LocalStore(StoreConfig(Path(d),"LFC-Reg-System","test")) as store:
        m=Migration(1,"Fixture",("CREATE TABLE fixture(id TEXT PRIMARY KEY)",))
        runner=MigrationRunner(store)
        if runner.apply((m,))["applied"]!=[1] or runner.apply((m,))["applied"]!=[]:
            raise SystemExit("Packaged data migration failed.")
print("Packaged isolated data migration passed.")
