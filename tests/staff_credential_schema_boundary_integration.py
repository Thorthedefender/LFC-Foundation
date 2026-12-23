"""Actual signed Staff16→18 continuity boundary; simulated CI, local TEST only."""
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import json,sqlite3,subprocess,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from bench_update.cache import CHANNEL,GitHubBenchCache
from bench_update.ci_evidence import digest,prepare,sign
from bench_update.connected_runtime import ConnectedBenchRuntime
from bench_update.local_bootstrap import initialize_local
from bench_update.migration_preview import _rows,_schema_rows
from bench_update.persistent_runtime import PersistentDiagnosticRuntime
from bench_update.supervisor import BenchSupervisor
from connected_bench_supervisor import host_binding,watcher_lock
from ecosystem_release import assemble,verify
from lfc_foundation.ecosystem.manifest import parse_release
from lfc_foundation.values import encode_canonical,new_id
from local_bootstrap_integration import Offline
from provision_test_signing import provision_test_signing
from stable_test_signing_supervisor_integration import HOST,payload
from test_ci_gate import POLICY,Reader
from test_github_bench_release import Source
from reviewed_adapter_schema_boundary_integration import readonly

def schema(conn,n):
    assert [x[0] for x in conn.execute("SELECT number FROM lfc_schema_migrations ORDER BY number")]==list(range(1,n+1))
    assert conn.execute("PRAGMA integrity_check").fetchone()==("ok",)
    assert conn.execute("PRAGMA foreign_key_check").fetchone() is None

def seed_staff(path):
    org,con,venue,event,actor,subject,member=(new_id() for _ in range(7))
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("INSERT INTO organizations VALUES(?,?)",(org,"Synthetic continuity org"))
        db.execute("INSERT INTO conventions VALUES(?,?,?)",(con,org,"Synthetic continuity convention"))
        db.execute("INSERT INTO venues VALUES(?,?,?)",(venue,org,"Synthetic continuity venue"))
        db.execute("INSERT INTO editions VALUES(?,?,?,?,?,?,?,'draft',0)",(event,org,con,venue,"Synthetic continuity event","2030-01-01T00:00:00.000Z","2030-01-02T00:00:00.000Z"))
        db.execute("INSERT INTO staff_identities VALUES(?,?,?,1)",(actor,"https://staff.synthetic.invalid",subject))
        db.execute("INSERT INTO staff_memberships VALUES(?,?,?,?,?,'active')",(member,actor,org,event,"volunteer"))
        db.execute("INSERT INTO staff_grants VALUES(?,?,?,?,0)",(member,"staff.shift.read","allow",2000000000))
        db.commit();schema(db,16)

def copy_staff(second,db,config,isolated):
    before=digest(db.read_bytes());isolated.mkdir(mode=0o700);copied=isolated/"staff.sqlite3"
    with readonly(db) as src,closing(sqlite3.connect(copied)) as dst:
        schema(src,16);original=_rows(src);ddl=_schema_rows(src)
        history=src.execute("SELECT * FROM lfc_schema_migrations ORDER BY number").fetchall()
        src.backup(dst);schema(dst,16)
    copied.chmod(0o600)
    manifest=parse_release((second/"manifest.json").read_bytes())
    staff=next(row for row in manifest["artifacts"] if row["id"]=="staff-service")
    cmd=[sys.executable,str(second/staff["name"]),"--foundation-candidate",str(second),
         "--config",str(config),"--store-root",str(isolated)]
    result=subprocess.run([*cmd,"migrate"],check=True,capture_output=True,timeout=45)
    assert json.loads(result.stdout)["applied"]==[17,18]
    subprocess.run([*cmd,"doctor"],check=True,capture_output=True,timeout=45)
    tables={"staff_local_credentials","staff_local_access","staff_local_budget","staff_local_events","staff_local_password_events"}
    with readonly(copied) as conn:
        schema(conn,18);after=_rows(conn);after_ddl=_schema_rows(conn)
        assert set(after)-set(original)==tables
        assert all(after[t]==x for t,x in original.items())
        assert all(after[t][1]==0 for t in tables)
        assert all(r in after_ddl for r in ddl)
        assert {(r[0],r[1],r[2]) for r in after_ddl if r not in ddl}=={("table",t,t) for t in tables}|{("index","staff_local_access_actor","staff_local_access")}
        assert conn.execute("SELECT * FROM lfc_schema_migrations WHERE number<=16 ORDER BY number").fetchall()==history
    assert digest(db.read_bytes())==before
    with readonly(db) as conn:schema(conn,16)

def run(old_recipe,new_recipe):
    with TemporaryDirectory(prefix="lfc-staff18-boundary-",dir="/tmp") as td:
        root=Path(td);private=root/"signers"
        pins=provision_test_signing(private,confirm_test_only=True)
        pub,p256=private/"release-ed25519.pub",private/"native-p256.pub"
        ed_key,p_key=private/"release-ed25519.seed",private/"native-p256.scalar"
        ed_digest=pins["ed25519_public_sha256"]
        opts={"test_ed25519_key":ed_key,"test_ed25519_public_sha256":ed_digest,
              "test_p256_key":p_key,"test_p256_public_sha256":pins["p256_public_sha256"]}
        first,second=root/"old",root/"new"
        for seq,recipe,dir_ in ((1,old_recipe,first),(2,new_recipe,second)):
            assemble(recipe,dir_,CHANNEL,HOST,seq,**opts)
            verify(dir_,pub,CHANNEL,HOST,require_native_receipts=True,p256_key=p256,require_p256=True)
        first_files,second_files=payload(first),payload(second)
        first_sha,second_sha=(digest(x["manifest.json"]) for x in (first_files,second_files))
        cert,key=root/"tls-cert.pem",root/"tls-key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-staff-boundary","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600);trusted=pub.read_bytes()
        fresh=GitHubBenchCache(root/"fresh-cache",Offline(),trusted,HOST)
        outcome,report=initialize_local(fresh,second,second_sha,ed_digest,root/"fresh-host",root/"fresh-runtime",cert,key)
        assert outcome=="activated" and report["current"]["sequence"]==2
        with readonly(root/"fresh-runtime"/"staff"/"staff.sqlite3") as conn:schema(conn,18)
        with readonly(root/"fresh-runtime"/"reg"/"reg.sqlite3") as conn:schema(conn,13)
        host,path=root/"host",root/"runtime"
        cache=GitHubBenchCache(root/"cache",Offline(),trusted,HOST)
        outcome,report=initialize_local(cache,first,first_sha,ed_digest,host,path,cert,key)
        assert outcome=="activated" and report["current"]["sequence"]==1
        db=path/"staff"/"staff.sqlite3";seed_staff(db)
        allstores=[db,path/"reg"/"reg.sqlite3",path/"website"/"website.sqlite3"]
        policy=encode_canonical(POLICY)
        common=(second,HOST,trusted,ed_digest,policy,digest(policy),second_sha,second_sha,True)
        preview,signed=root/"review",root/"signed"
        evidence=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),preview)
        sign(*common,preview,digest(evidence),ed_key,Reader(),signed)
        cache.source=Source({**second_files,**payload(signed)})
        binding=host_binding(cache,host,runtime=path,baseline=first)
        with watcher_lock(host):
            diagnostic=PersistentDiagnosticRuntime(path,cert,key,first,binding)
            before=diagnostic._state();runtime=ConnectedBenchRuntime(diagnostic,trusted,HOST)
            supervisor=BenchSupervisor(cache,policy,Reader(),host,runtime,cert,key)
            try:
                outcome,report=supervisor.tick()
                assert outcome=="rollback-verified",outcome
                assert report["current"]["sequence"]==1 and report["pending"] is None and not report["blocked"]
                assert diagnostic.continuity(before)
                with supervisor.session_release() as committed:
                    assert digest((committed/"manifest.json").read_bytes())==first_sha
                    assert runtime.health(committed)
                journal=(host/"state.json").read_bytes()
                assert supervisor.tick()[0]=="replay-denied"
                assert (host/"state.json").read_bytes()==journal and diagnostic.continuity(before)
            finally:runtime.stop()
        # Health checks may change SQLite file pages; validate complete semantic
        # continuity and then exact original file preservation across copy-only review.
        with readonly(db) as conn:schema(conn,16)
        post={p:digest(p.read_bytes()) for p in allstores}
        copy_staff(second,db,path/"test-config.json",root/"isolated-staff-copy")
        assert post=={p:digest(p.read_bytes()) for p in allstores}
        assert (host/"state.json").read_bytes()==journal
        assert payload(first)==first_files and payload(second)==second_files
        print("Fresh signed Staff18/Reg13 cohort healthy; normal watcher refused implicit Staff16→18 and verified previous healthy rollback/replay denial. Explicit owning Staff copy-only migration [17,18] preserved original signed stores and history.")

if __name__=="__main__":run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
