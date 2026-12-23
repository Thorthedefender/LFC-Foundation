"""Actual TEST-only stable signer→bootstrap→CI review→normal watcher, zero GitHub."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from provision_test_signing import provision_test_signing
from ecosystem_release import assemble, verify
from bench_update.cache import CHANNEL, GitHubBenchCache
from bench_update.ci_evidence import prepare, sign, digest
from bench_update.connected_runtime import ConnectedBenchRuntime
from bench_update.local_bootstrap import initialize_local
from bench_update.persistent_runtime import PersistentDiagnosticRuntime
from bench_update.supervisor import BenchSupervisor
from connected_bench_supervisor import host_binding, watcher_lock
from lfc_foundation.values import encode_canonical
from test_ci_gate import Reader, POLICY
from test_github_bench_release import Source
from local_bootstrap_integration import Offline

HOST = "linux-x86_64-cpython312"


def payload(directory):
    return {p.name:p.read_bytes() for p in directory.iterdir() if p.is_file()}


def run(recipe, next_recipe=None, *, compatible_next=False):
    if compatible_next and next_recipe is None:raise ValueError("Exact compatible successor recipe required")
    cross_schema=next_recipe is not None and not compatible_next
    # Provision outside the checkout/workspace in an isolated temporary root,
    # exactly the same external protected-key path as the owner-local tooling.
    with TemporaryDirectory(prefix="lfc-stable-keys-",dir="/tmp") as td:
        root=Path(td);private=root/"signers";pins=provision_test_signing(private,confirm_test_only=True)
        public=private/"release-ed25519.pub";p256=private/"native-p256.pub"
        ed_key=private/"release-ed25519.seed";p_key=private/"native-p256.scalar"
        immutable={p.name:sha256(p.read_bytes()).hexdigest() for p in private.iterdir()}
        ed_digest=pins["ed25519_public_sha256"];p_digest=pins["p256_public_sha256"]
        signer_options={"test_ed25519_key":ed_key,"test_ed25519_public_sha256":ed_digest,
                        "test_p256_key":p_key,"test_p256_public_sha256":p_digest}
        first,second=root/"sequence1",root/"sequence2"
        for sequence,directory in ((1,first),(2,second)):
            assemble(recipe if sequence==1 or next_recipe is None else next_recipe,directory,CHANNEL,HOST,sequence,**signer_options)
            verify(directory,public,CHANNEL,HOST,require_native_receipts=True,p256_key=p256,require_p256=True)
            assert (directory/"test-public-key.bin").read_bytes()==public.read_bytes()
            assert (directory/"native-p256-test-public-key.bin").read_bytes()==p256.read_bytes()
        first_files,second_files=payload(first),payload(second)
        first_sha=digest(first_files["manifest.json"]);second_sha=digest(second_files["manifest.json"])
        assert first_sha!=second_sha
        from lfc_foundation.ecosystem.manifest import parse_release
        first_manifest=parse_release(first_files["manifest.json"]);second_manifest=parse_release(second_files["manifest.json"])
        if next_recipe is None:assert first_manifest["artifacts"]==second_manifest["artifacts"]
        else:assert first_manifest["artifacts"]!=second_manifest["artifacts"]
        assert first_manifest["sequence"]==1 and second_manifest["sequence"]==2
        assert first_manifest["key_id"]==second_manifest["key_id"]==ed_digest
        cert,key=root/"tls-cert.pem",root/"tls-key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256",
            "-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-stable-test",
            "-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600)
        cache=GitHubBenchCache(root/"cache",Offline(),public.read_bytes(),HOST)
        host,runtime_path=root/"host",root/"runtime"
        result,status=initialize_local(cache,first,first_sha,ed_digest,host,runtime_path,cert,key)
        assert result=="activated" and status["current"]["sequence"]==1 and status["current"]["release_id"]==first_manifest["release_id"]
        assert cache.state() is None and not any(cache.releases.iterdir())
        state1=(host/"state.json").read_bytes()
        if cross_schema:
            # Actual terminal preview must authenticate the exact two manifests,
            # never alter existing roots, and return a copy-only redacted report.
            command=[sys.executable,str(ROOT/"scripts/connected_bench_supervisor.py"),
                "--cache",str(cache.root),"--host-root",str(host),"--trusted-key",str(public),
                "--trusted-key-sha256",ed_digest,"--host-platform",HOST,"migration-preview",
                "--candidate",str(second),"--expected-current-manifest-sha256",first_sha,
                "--expected-candidate-manifest-sha256",second_sha]
            import sqlite3
            from contextlib import closing
            from lfc_foundation.values import new_id
            # Nonempty independent synthetic source stores before preview.
            org,event,page=new_id(),new_id(),new_id()
            source=runtime_path/"staff"/"staff.sqlite3"
            regdb=runtime_path/"reg"/"reg.sqlite3"
            webdb=runtime_path/"website"/"website.sqlite3"
            with closing(sqlite3.connect(source)) as conn:
                conn.execute("INSERT INTO organizations(id,name) VALUES(?,?)",(org,"Synthetic source witness"));conn.commit()
            with closing(sqlite3.connect(regdb)) as conn:
                conn.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",(event,org,"Synthetic source witness",
                    "2030-01-01T00:00:00.000Z","2030-01-02T00:00:00.000Z","published",1,"1.0.0","2026-12-23T00:00:00.000Z"));conn.commit()
            with closing(sqlite3.connect(webdb)) as conn:
                conn.execute("INSERT INTO editorial_pages VALUES(?,?,?,?,?,?)",(page,org,event,"synthetic-witness",1,None));conn.commit()
            prior=sha256(source.read_bytes()).hexdigest()
            protected=[host/"state.json",host/"host-binding.json",runtime_path/"runtime-marker.json",
                       runtime_path/"backup-key.bin",runtime_path/"test-config.json",source,regdb,webdb]
            unchanged={path:sha256(path.read_bytes()).hexdigest() for path in protected}
            good=subprocess.run(command,check=True,capture_output=True,text=True,timeout=90)
            import json
            result=json.loads(good.stdout)
            assert result["status"]=="verified-copy-only" and result["migration"]==16
            assert result["original_store_preserved"] and result["old_rows_preserved"] and result["added_tables_empty"]
            assert len(result["source_store_sha256"])==len(result["target_store_sha256"])==64 and result["source_store_sha256"]!=result["target_store_sha256"]
            assert not result["activation_authorized"] and not result["github_actions_authorized"]
            assert not result["candidate_sequence_consumed"]
            assert result["current_manifest_sha256"]==first_sha and result["candidate_manifest_sha256"]==second_sha
            assert str(root) not in good.stdout and "Synthetic migration" not in good.stdout
            assert subprocess.run([*command[:-1],"0"*64],capture_output=True,timeout=90).returncode==2
            stale=command.copy();stale[stale.index("--expected-current-manifest-sha256")+1]="0"*64
            assert subprocess.run(stale,capture_output=True,timeout=90).returncode==2
            from bench_update.operator_status import _locked
            with _locked(host/"connected-session.lock"):
                assert subprocess.run(command,capture_output=True,timeout=90).returncode==2
            print("Actual local migration-preview CLI: exact manifest/key, isolated copy and digest evidence, stale and busy denial; current journal/data unchanged.")
            assert sha256(source.read_bytes()).hexdigest()==prior and (host/"state.json").read_bytes()==state1
            assert unchanged=={path:sha256(path.read_bytes()).hexdigest() for path in protected}
            # Explicit stage requires a freshly reviewed digest of every
            # source store; it creates only a new inert generation.
            stage_command=command.copy()
            stage_command[stage_command.index("migration-preview")]="migration-stage"
            stage_command+=["--expected-source-state-sha256",result["source_state_sha256"],
                            "--confirm-test-generation"]
            wrong=stage_command.copy()
            wrong[wrong.index("--expected-source-state-sha256")+1]="0"*64
            assert subprocess.run(wrong,capture_output=True,timeout=90).returncode==2
            assert not (host/"generations").exists()
            # Simulate an empty destination raced between final checks and publication.
            from unittest.mock import patch
            from bench_update.atomic_publish import publish_no_replace
            from bench_update.migration_preview import preview as preview_generation
            from lfc_foundation.ecosystem.manifest import ReleaseError
            raced=[]
            def collision(stage,destination):
                destination.mkdir(mode=0o700);raced.append(destination)
                return publish_no_replace(stage,destination)
            with patch("bench_update.migration_generation.publish_no_replace",side_effect=collision):
                try:preview_generation(host,cache.root,public.read_bytes(),HOST,second,first_sha,second_sha,
                                       expected_source_state=result["source_state_sha256"])
                except ReleaseError:pass
                else:raise AssertionError("Race overwrote an existing empty directory")
            assert len(raced)==1 and raced[0].is_dir() and not any(raced[0].iterdir())
            raced[0].rmdir()  # only the fixture's deliberately created empty collision
            assert unchanged=={path:sha256(path.read_bytes()).hexdigest() for path in protected}
            stage=json.loads(subprocess.run(stage_command,check=True,capture_output=True,text=True,timeout=120).stdout)
            assert stage["status"]=="staged-not-activated" and not stage["activation_authorized"]
            generation=host/"generations"/stage["staged_generation"]["generation_id"]
            evidence=(generation/"generation-evidence.json").read_bytes()
            assert sha256(evidence).hexdigest()==stage["staged_generation"]["generation_evidence_sha256"]
            assert json.loads(evidence)["source_stores"]==result["source_stores"]
            assert json.loads(evidence)["target_stores"]==stage["staged_generation"]["target_stores"]
            assert not json.loads(evidence)["activation_authorized"]
            from bench_update.generation_validation import verify_inert_generation
            from bench_update.operator_status import _locked
            evidence_sha=stage["staged_generation"]["generation_evidence_sha256"]
            with _locked(host/"connected-session.lock"),_locked(host/"update.lock"):
                verified=verify_inert_generation(host,cache.root,public.read_bytes(),HOST,second,evidence_sha)
                assert verified["generation"]==generation and not verified["pending"]
                assert verified["source_manifest_sha256"]==first_sha and verified["target_manifest_sha256"]==second_sha
                try:verify_inert_generation(host,cache.root,public.read_bytes(),HOST,second,"0"*64)
                except ReleaseError:pass
                else:raise AssertionError("Wrong independent review digest accepted")
                # Tamper only the disposable inactive generation, restore the
                # fixture byte-for-byte and require denial despite valid evidence.
                staged_reg=generation/"reg"/"reg.sqlite3";valid=staged_reg.read_bytes()
                with closing(sqlite3.connect(staged_reg)) as altered:
                    altered.execute("UPDATE event_refs SET label=? WHERE event_id=?",("Synthetic tamper",event));altered.commit()
                try:verify_inert_generation(host,cache.root,public.read_bytes(),HOST,second,evidence_sha)
                except ReleaseError:pass
                else:raise AssertionError("Changed staged data accepted")
                staged_reg.write_bytes(valid)
                assert verify_inert_generation(host,cache.root,public.read_bytes(),HOST,second,evidence_sha)==verified
                # The separately generated private backup key and empty backup
                # directory must match the independently reviewed evidence.
                key_path=generation/"backup-key.bin";valid_key=key_path.read_bytes()
                key_path.write_bytes(bytes([valid_key[0]^1])+valid_key[1:])
                try:verify_inert_generation(host,cache.root,public.read_bytes(),HOST,second,evidence_sha)
                except ReleaseError:pass
                else:raise AssertionError("Changed staged backup key accepted")
                key_path.write_bytes(valid_key)
                stray=generation/"backups"/"synthetic-stray";stray.write_bytes(b"synthetic")
                try:verify_inert_generation(host,cache.root,public.read_bytes(),HOST,second,evidence_sha)
                except ReleaseError:pass
                else:raise AssertionError("Unexpected staged backup accepted")
                stray.unlink()
                assert verify_inert_generation(host,cache.root,public.read_bytes(),HOST,second,evidence_sha)==verified
            print("Inert generation independently reverified: exact signed source, target, evidence, all source/target data, tampering denied.")
            gen_before={str(path.relative_to(generation)):sha256(path.read_bytes()).hexdigest()
                        for path in generation.rglob("*") if path.is_file()}
            assert subprocess.run(stage_command,capture_output=True,timeout=120).returncode==2
            assert gen_before=={str(path.relative_to(generation)):sha256(path.read_bytes()).hexdigest()
                                for path in generation.rglob("*") if path.is_file()}
            assert unchanged=={path:sha256(path.read_bytes()).hexdigest() for path in protected}
            # Independently reopen the copy under the exact target baseline.
            # No HostUpdater activation/journal selection occurs.
            generation_runtime=PersistentDiagnosticRuntime(generation,cert,key,second,
                sha256((host/"host-binding.json").read_bytes()).hexdigest())
            assert not generation_runtime.fresh
            for store,query,parameter,expected in (
                ("staff","SELECT name FROM organizations WHERE id=?",org,"Synthetic source witness"),
                ("reg","SELECT label FROM event_refs WHERE event_id=?",event,"Synthetic source witness"),
                ("website","SELECT slug FROM editorial_pages WHERE id=?",page,"synthetic-witness")):
                with closing(sqlite3.connect((generation/store/(store+".sqlite3")).as_uri()+"?mode=ro",uri=True)) as conn:
                    assert conn.execute(query,(parameter,)).fetchone()==(expected,)
            try:
                generation_runtime.activate(second)
                assert generation_runtime.health(second)
            finally:generation_runtime.stop()
            assert unchanged=={path:sha256(path.read_bytes()).hexdigest() for path in protected}
            print("Exact all-store stage: owning doctors and independent target-generation readiness, stale and repeat denial; source and journal preserved.")

        policy=encode_canonical(POLICY)
        common=(second,HOST,public.read_bytes(),ed_digest,policy,digest(policy),second_sha,second_sha,True)
        preview=root/"review";signed=root/"signed";runs=[{"workflow_id":42,"run_id":200,"attempt":1}]
        evidence=prepare(*common,runs,Reader(),preview)
        sign(*common,preview,digest(evidence),ed_key,Reader(),signed)
        assert (signed/"ci-evidence.json").read_bytes()==evidence
        signature=(signed/"ci-evidence.ed25519").read_bytes()
        source=Source({**second_files,**payload(signed)})
        cache.source=source
        binding=host_binding(cache,host,runtime=runtime_path,baseline=first)
        with watcher_lock(host):
            diagnostic=PersistentDiagnosticRuntime(runtime_path,cert,key,first,binding)
            assert not diagnostic.fresh
            data_before=diagnostic._state()
            if cross_schema:
                pending_verified=[]
                class InspectingRuntime(ConnectedBenchRuntime):
                    def activate(self,release):
                        if digest((release/"manifest.json").read_bytes())==second_sha:
                            proof=verify_inert_generation(host,cache.root,cache.key,HOST,release,evidence_sha)
                            assert proof["pending"] and proof["source_continuity"]==data_before
                            pending_verified.append(proof["evidence_sha256"])
                            print("Exact inert generation verified against actual pending activation journal; no selection.")
                        return super().activate(release)
                runtime=InspectingRuntime(diagnostic,cache.key,cache.host)
            else:runtime=ConnectedBenchRuntime(diagnostic,cache.key,cache.host)
            reader=Reader()
            supervisor=BenchSupervisor(cache,policy,reader,host,runtime,cert,key)
            try:
                # Validly transported but tampered signature: stage only, no
                # CI API query and no journal/data mutation.
                source.files["ci-evidence.ed25519"]=bytes([signature[0]^1])+signature[1:]
                assert supervisor.tick()==("ci-denied",None)
                assert reader.calls==[] and (host/"state.json").read_bytes()==state1
                assert diagnostic.continuity(data_before)
                with supervisor.session_release() as committed:
                    assert digest((committed/"manifest.json").read_bytes())==first_sha and runtime.health(committed)
                # Fresh signature, failed required job: again cannot activate.
                source.files["ci-evidence.ed25519"]=signature
                reader.results["jobs"][1]["conclusion"]="failure"
                assert supervisor.tick()==("ci-denied",None)
                assert (host/"state.json").read_bytes()==state1 and diagnostic.continuity(data_before)
                # Actual normal supervisor tick consumes the independently
                # locally prepared/test-signed proof with fresh fake metadata.
                reader.results["jobs"][1]["conclusion"]="success"
                outcome,report=supervisor.tick()
                if cross_schema:
                    # A changed owning schema is denied rather than implicitly
                    # migrated in the persistent host. The consumed sequence
                    # cannot be replayed, and the old release remains healthy.
                    assert outcome=="rollback-verified",outcome
                    assert pending_verified==[evidence_sha]
                    assert report["current"]["release_id"]==first_manifest["release_id"] and report["pending"] is None and not report["blocked"]
                    assert diagnostic.continuity(data_before)
                    with supervisor.session_release() as committed:
                        assert digest((committed/"manifest.json").read_bytes())==first_sha and runtime.health(committed)
                    final=(host/"state.json").read_bytes()
                    assert supervisor.tick()[0]=="replay-denied"
                    assert (host/"state.json").read_bytes()==final and diagnostic.continuity(data_before)
                else:
                    assert outcome=="activated" and report["current"]["sequence"]==2
                    assert report["current"]["release_id"]==second_manifest["release_id"] and report["pending"] is None and not report["blocked"]
                    assert diagnostic.continuity(data_before)
                    with supervisor.session_release() as committed:
                        assert digest((committed/"manifest.json").read_bytes())==second_sha and runtime.health(committed)
                    old=host/"releases"/f"r-{1:010d}-{first_manifest['release_id']}"
                    assert digest((old/"manifest.json").read_bytes())==first_sha
                    assert cache.state()["manifest_sha256"]==second_sha
                    final=(host/"state.json").read_bytes()
                    assert supervisor.tick()[0]=="current"
                    assert (host/"state.json").read_bytes()==final and diagnostic.continuity(data_before)
            finally:
                runtime.stop()
        if cross_schema:
            # Even a consumed sequence may be rehearsed, never activated.
            post_rollback={path:sha256(path.read_bytes()).hexdigest() for path in protected}
            consumed=json.loads(subprocess.run(command,check=True,capture_output=True,text=True,timeout=90).stdout)
            assert consumed["candidate_sequence_consumed"] and not consumed["activation_authorized"]
            with _locked(host/"connected-session.lock"),_locked(host/"update.lock"):
                try:verify_inert_generation(host,cache.root,public.read_bytes(),HOST,second,evidence_sha)
                except ReleaseError:pass
                else:raise AssertionError("Consumed staged generation accepted")
            assert subprocess.run(stage_command,capture_output=True,timeout=90).returncode==2
            assert post_rollback=={path:sha256(path.read_bytes()).hexdigest() for path in protected}
            # The owning migrator operates only on a new isolated copy of the
            # synthetic test store. No implicit or real host migration.
            import sqlite3
            from contextlib import closing
            from lfc_foundation.values import new_id
            original=runtime_path/"staff"/"staff.sqlite3"
            before=sha256(original.read_bytes()).hexdigest()
            isolated=root/"isolated-staff-migration";isolated.mkdir(mode=0o700)
            copied=isolated/"staff.sqlite3"
            with closing(sqlite3.connect(original.as_uri()+"?mode=ro",uri=True)) as src, closing(sqlite3.connect(copied)) as dst:
                src.backup(dst)
                assert [row[0] for row in dst.execute("SELECT number FROM lfc_schema_migrations ORDER BY number")]==list(range(1,16))
                org=new_id();dst.execute("INSERT INTO organizations(id,name) VALUES(?,?)",(org,"Synthetic migration continuity witness"));dst.commit()
            copied.chmod(0o600)
            new_staff=next(row for row in second_manifest["artifacts"] if row["id"]=="staff-service")
            cmd=[sys.executable,str(second/new_staff["name"]),"--foundation-candidate",str(second),"--config",str(runtime_path/"test-config.json"),"--store-root",str(isolated)]
            subprocess.run([*cmd,"migrate"],check=True,capture_output=True,timeout=30)
            subprocess.run([*cmd,"doctor"],check=True,capture_output=True,timeout=30)
            with closing(sqlite3.connect(copied.as_uri()+"?mode=ro",uri=True)) as conn:
                assert conn.execute("SELECT name FROM organizations WHERE id=?",(org,)).fetchone()==("Synthetic migration continuity witness",)
                assert [row[0] for row in conn.execute("SELECT number FROM lfc_schema_migrations ORDER BY number")]==list(range(1,17))
                assert conn.execute("SELECT count(*) FROM staff_role_change_events").fetchone()==(0,)
                assert conn.execute("PRAGMA integrity_check").fetchone()==("ok",)
                assert conn.execute("PRAGMA foreign_key_check").fetchone() is None
            assert sha256(original.read_bytes()).hexdigest()==before
            print("Cross-schema stable signer: normal watcher denied unsafe implicit migration, verified rollback and replay denial. Explicit owning Staff migration 15→16 on independent synthetic copy preserved data; no original store mutation.")
        assert payload(first)==first_files and payload(second)==second_files
        assert immutable=={p.name:sha256(p.read_bytes()).hexdigest() for p in private.iterdir()}
        secrets=(ed_key.read_bytes(),p_key.read_bytes())
        for directory in (first,second,cache.root,host,runtime_path,preview,signed):
            for path in directory.rglob("*"):
                if path.is_file():
                    raw=path.read_bytes()
                    assert all(secret not in raw for secret in secrets)
        if not cross_schema:print("Actual stable TEST-key sequence1 bootstrap → tampered evidence and failed job stage-only → reviewed sequence2 normal watcher activation; "+("different compatible artifact bytes" if compatible_next else "same immutable artifact bytes")+", healthy persistent DB continuity, prior release retained, private keys absent outside holder. No external network/Actions.")


if __name__=="__main__":
    from argparse import ArgumentParser
    p=ArgumentParser(description=__doc__);p.add_argument("recipe",type=Path);p.add_argument("next_recipe",type=Path,nargs="?");p.add_argument("--compatible-next",action="store_true")
    args=p.parse_args()
    run(args.recipe.resolve(),args.next_recipe.resolve() if args.next_recipe else None,compatible_next=args.compatible_next)
