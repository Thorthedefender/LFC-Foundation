"""Exact signed credential generation stage after reviewed source digest."""
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import json,sqlite3,subprocess,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from bench_update.cache import CHANNEL,GitHubBenchCache
from bench_update.ci_evidence import digest
from bench_update.local_bootstrap import initialize_local
from bench_update.operator_status import _locked
from bench_update.migration_preview import _rows,_schema_rows
from ecosystem_release import assemble,verify
from lfc_foundation.values import encode_canonical
from local_bootstrap_integration import Offline
from provision_test_signing import provision_test_signing
from stable_test_signing_supervisor_integration import HOST
from reviewed_adapter_schema_boundary_integration import readonly,seed_reg
from staff_credential_schema_boundary_integration import seed_staff,schema


def hashes(paths):
    return {p:digest(p.read_bytes()) for p in paths}


def run(role_recipe,reviewed_recipe,new_recipe):
    with TemporaryDirectory(prefix="lfc-credential-copy-review-",dir="/tmp") as td:
        root=Path(td);private=root/"signers"
        pins=provision_test_signing(private,confirm_test_only=True)
        pub,p256=private/"release-ed25519.pub",private/"native-p256.pub"
        opts={"test_ed25519_key":private/"release-ed25519.seed","test_ed25519_public_sha256":pins["ed25519_public_sha256"],
              "test_p256_key":private/"native-p256.scalar","test_p256_public_sha256":pins["p256_public_sha256"]}
        role,reviewed,target=(root/x for x in ("role","reviewed","target"))
        for seq,recipe,output in ((1,role_recipe,role),(2,reviewed_recipe,reviewed),(3,new_recipe,target)):
            assemble(recipe,output,CHANNEL,HOST,seq,**opts)
            verify(output,pub,CHANNEL,HOST,require_native_receipts=True,p256_key=p256,require_p256=True)
        trusted=pub.read_bytes();key_sha=digest(trusted)
        target_sha=digest((target/"manifest.json").read_bytes())
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-credential-review","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600)
        for source,reg_old,reg_applied in ((role,12,[13]),(reviewed,13,[])):
            bench=root/(source.name+"-bench");bench.mkdir(mode=0o700)
            host,runtime=bench/"host",bench/"runtime"
            cache=GitHubBenchCache(bench/"cache",Offline(),trusted,HOST)
            source_sha=digest((source/"manifest.json").read_bytes())
            outcome,status=initialize_local(cache,source,source_sha,key_sha,host,runtime,cert,key)
            assert outcome=="activated"
            staff=runtime/"staff"/"staff.sqlite3";reg=runtime/"reg"/"reg.sqlite3"
            seed_staff(staff);reg_rows=seed_reg(reg)
            with readonly(staff) as conn:schema(conn,16)
            with readonly(reg) as conn:schema(conn,reg_old)
            protected=[host/"state.json",host/"host-binding.json",runtime/"runtime-marker.json",
                       runtime/"backup-key.bin",runtime/"test-config.json",staff,reg,runtime/"website"/"website.sqlite3"]
            before=hashes(protected)
            common=["credential-migration-preview","--candidate",str(target),"--expected-current-manifest-sha256",source_sha,
                    "--expected-candidate-manifest-sha256",target_sha]
            cmd=[sys.executable,str(ROOT/"scripts/connected_bench_supervisor.py"),"--cache",str(cache.root),
                 "--host-root",str(host),"--trusted-key",str(pub),"--trusted-key-sha256",key_sha,"--host-platform",HOST,*common]
            result=json.loads(subprocess.run(cmd,check=True,capture_output=True,text=True,timeout=90).stdout)
            assert result["status"]=="verified-copy-only"
            assert result["reviews"]["staff"]["migrations"]==[17,18]
            assert result["reviews"]["reg"]["migrations"]==reg_applied
            assert result["reviews"]["website"]["migrations"]==[]
            assert result["original_stores_preserved"] and not result["activation_authorized"] and not result["github_actions_authorized"]
            assert not result["candidate_sequence_consumed"]
            for review in result["reviews"].values():
                assert review["original_rows_preserved"] and review["added_tables_empty"]
            assert hashes(protected)==before and not (host/"generations").exists()
            # Actual operator wrapper, profile and exact digest inputs.
            profile=bench/"profile.json"
            profile_data={"schema_version":1,"profile":"test","host_platform":HOST,"bench_root":str(bench),
                          "baseline":str(source),"baseline_manifest_sha256":source_sha,
                          "trusted_key":str(pub),"trusted_key_sha256":key_sha,"tls_cert":str(cert),"tls_key":str(key),
                          "ci_policy":None,"ci_policy_sha256":None,"migration_evidence_sha256":None,
                          "session":{"bind":"192.168.50.1","clients":["192.168.50.2"],"lifetime":900,
                                     "owner_bind_ipv6":None,"owner_inventory":None,"promotion":None}}
            profile.write_bytes(encode_canonical(profile_data));profile.chmod(0o600)
            wrapper=[sys.executable,str(ROOT/"scripts/operator/benchctl.py"),"--profile",str(profile),*common]
            check=json.loads(subprocess.run(wrapper,check=True,capture_output=True,text=True,timeout=90).stdout)
            # The two disposable copy migrations may record different times.
            assert check["source_state_sha256"]==result["source_state_sha256"]
            assert {k:v["migrations"] for k,v in check["reviews"].items()}=={k:v["migrations"] for k,v in result["reviews"].items()}
            stale=cmd.copy();stale[stale.index("--expected-current-manifest-sha256")+1]="0"*64
            assert subprocess.run(stale,capture_output=True,timeout=30).returncode==2
            wrong=cmd.copy();wrong[wrong.index("--expected-candidate-manifest-sha256")+1]="0"*64
            assert subprocess.run(wrong,capture_output=True,timeout=30).returncode==2
            substitute=cmd.copy();substitute[substitute.index("--candidate")+1]=str(reviewed)
            substitute[substitute.index("--expected-candidate-manifest-sha256")+1]=digest((reviewed/"manifest.json").read_bytes())
            assert subprocess.run(substitute,capture_output=True,timeout=30).returncode==2
            with _locked(host/"connected-session.lock"):
                assert subprocess.run(cmd,capture_output=True,timeout=30).returncode==2
            profile_data["migration_evidence_sha256"]="0"*64
            profile.write_bytes(encode_canonical(profile_data))
            assert subprocess.run(wrapper,capture_output=True,timeout=30).returncode==2
            assert hashes(protected)==before and not (host/"generations").exists()
            assert str(root) not in json.dumps(result) and reg_rows[0][0] not in json.dumps(result)
            with readonly(staff) as conn:schema(conn,16)
            with readonly(reg) as conn:schema(conn,reg_old)
            # Explicit separate source reviewed stage: no linked profile, no
            # silent confirmation, stale digest denied before any directory.
            profile_data["migration_evidence_sha256"]=None
            profile.write_bytes(encode_canonical(profile_data))
            stage=wrapper.copy();stage[stage.index("credential-migration-preview")]="credential-migration-stage"
            stage+=["--expected-source-state-sha256",result["source_state_sha256"]]
            assert subprocess.run(stage,capture_output=True,timeout=30).returncode==2
            stage.append("--confirm-test-generation")
            stale=stage.copy();stale[stale.index("--expected-source-state-sha256")+1]="0"*64
            assert subprocess.run(stale,capture_output=True,timeout=30).returncode==2
            assert not (host/"generations").exists()
            staged=json.loads(subprocess.run(stage,check=True,capture_output=True,text=True,timeout=120).stdout)
            assert staged["status"]=="staged-not-activated" and not staged["activation_authorized"]
            proof=staged["staged_generation"]
            generation=host/"generations"/proof["generation_id"]
            evidence=generation/"generation-evidence.json";raw=evidence.read_bytes()
            assert digest(raw)==proof["generation_evidence_sha256"]
            value=json.loads(raw);assert value["schema_version"]==2 and value["transition"]=="credential-schema-18-13"
            assert value["source_stores"]==result["source_stores"] and value["target_stores"]==proof["target_stores"]
            assert value["source_manifest_sha256"]==source_sha and value["target_manifest_sha256"]==target_sha
            assert value["activation_authorized"] is False
            assert (generation/"backup-key.bin").read_bytes()!=(runtime/"backup-key.bin").read_bytes()
            assert not any((generation/"backups").iterdir())
            for store,n in (("staff",18),("reg",13),("website",None)):
                source_db=runtime/store/(store+".sqlite3");target_db=generation/store/(store+".sqlite3")
                with readonly(source_db) as a, readonly(target_db) as b:
                    rows_before=_rows(a);rows_after=_rows(b)
                    assert all(rows_after[k]==v for k,v in rows_before.items())
                    assert all(x in _schema_rows(b) for x in _schema_rows(a))
                    if n is not None:schema(b,n)
                    if store!="staff" and not (store=="reg" and reg_applied):
                        assert value["source_stores"][store]==value["target_stores"][store]
            verify_cmd=[sys.executable,str(ROOT/"scripts/operator/benchctl.py"),"--profile",str(profile),
                    "credential-generation-verify","--candidate",str(target),
                    "--expected-generation-evidence-sha256",proof["generation_evidence_sha256"]]
            checked=json.loads(subprocess.run(verify_cmd,check=True,capture_output=True,text=True,timeout=60).stdout)
            assert checked["status"]=="verified-inert-credential-generation" and not checked["activation_authorized"]
            assert checked["generation_evidence_sha256"]==proof["generation_evidence_sha256"]
            wrong=verify_cmd.copy();wrong[-1]="0"*64
            assert subprocess.run(wrong,capture_output=True,timeout=30).returncode==2
            with _locked(host/"update.lock"):
                assert subprocess.run(verify_cmd,capture_output=True,timeout=30).returncode==2
            evidence.write_bytes(raw+b" ")
            assert subprocess.run(verify_cmd,capture_output=True,timeout=30).returncode==2
            evidence.write_bytes(raw)
            staged_db=generation/"staff"/"staff.sqlite3";db_before=staged_db.read_bytes()
            with closing(sqlite3.connect(staged_db)) as tamper:
                tamper.execute("INSERT INTO organizations VALUES(?,?)",("00000000-0000-4000-8000-000000000001","Synthetic tamper"))
                tamper.commit()
            assert subprocess.run(verify_cmd,capture_output=True,timeout=30).returncode==2
            staged_db.write_bytes(db_before)
            assert subprocess.run(verify_cmd,capture_output=True,timeout=60).returncode==0
            immutable=hashes([f for f in generation.rglob("*") if f.is_file()])
            assert subprocess.run(stage,capture_output=True,timeout=120).returncode==2
            assert hashes([f for f in generation.rglob("*") if f.is_file()])==immutable
            assert hashes(protected)==before
            # Source byte equality includes the exact activation journal.
            print("Exact",source.name,"credential generation staged, independent backup key, old data and journal preserved; duplicate and stale denial.")

        print("Actual exact signed isolated credential generations staged for both supported source cohorts, never activated.")

if __name__=="__main__":run(*(Path(x).resolve() for x in sys.argv[1:]))
