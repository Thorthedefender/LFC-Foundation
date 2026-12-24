"""Create only new empty TEST owning databases in an independent disposable lab."""
from hashlib import sha256
from pathlib import Path
import json,sqlite3,stat,subprocess,sys
from time import time

from lfc_foundation.ecosystem.bench import DiagnosticBenchRuntime,SERVICES
from lfc_foundation.ecosystem.engine import write_new,sync_dir
from lfc_foundation.ecosystem.manifest import ReleaseError,MAX_MANIFEST
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.recovery.health import schema_digest,verify_connection
from lfc_foundation.values import encode_canonical
from bench_update.generation_status import generation_status
from bench_update.local_bootstrap import require_no_local_bootstrap
from bench_update.migration_preview import _connect,_image,LIMIT
from bench_update.operator_status import _binding,_ExistingJournal,_locked,_root,_private
from bench_update.persistent_runtime import CONFIG,private_read
from bench_profile import load_profile,profile_digest
from owner_status_relay import _exact,HEX
from owner_reports_relay import disjoint


def need(ok):
    if not ok:raise ReleaseError("Exact reviewed independent TEST database lab required")


def _profile(path,profile_sha,host_sha):
    need(type(profile_sha) is str and HEX.fullmatch(profile_sha) and type(host_sha) is str and HEX.fullmatch(host_sha))
    path=Path(path).absolute();profile=load_profile(path,expected_sha=profile_sha)
    key=_exact(profile.trusted,profile.trusted_sha,32);need(len(key)==32)
    root=_root(profile.bench_root);host=_root(root/"host");cache=_root(root/"cache")
    marker=_exact(host/"host-binding.json",host_sha,4096,private=True)
    return path,profile,key,root,host,cache,marker


def _current(profile,key,host,cache,marker,expected,clock):
    need(type(expected) is str and HEX.fullmatch(expected))
    require_no_local_bootstrap(host);_binding(host,cache,key,profile.host_platform)
    need(private_read(host,"host-binding.json",4096)==marker)
    journal=_ExistingJournal(host,key,profile.host_platform,clock);state=journal.state()
    need(state["current"] is not None and state["pending"] is None and not state["blocked"])
    release,manifest=journal._existing(state["current"])
    need(sha256(read_artifact(release,"manifest.json",MAX_MANIFEST)).hexdigest()==expected)
    DiagnosticBenchRuntime._verify_runtime(release)
    return journal,release,manifest,state


def preview(profile_path,profile_sha,host_sha,expected,*,clock=time):
    path,profile,key,root,host,cache,marker=_profile(profile_path,profile_sha,host_sha)
    status=generation_status(host,cache,key,profile.host_platform,profile.migration_sha,
        recovery_evidence_sha256=profile.recovery_sha,clock=clock,include_store_inventory=True)
    need(status["current_manifest_sha256"]==expected and status["read_only"] is True and status["pending_recovery"] is False)
    with _locked(host/"connected-session.lock"),_locked(host/"update.lock"):
        _,release,manifest,_=_current(profile,key,host,cache,marker,expected,clock)
        need(manifest["sequence"]==status["current_sequence"] and profile_digest(path)==profile_sha)
        rows={}
        for lane,(owner,_,store) in SERVICES.items():
            if store is None:continue
            row=status["stores"][store];provider=DiagnosticBenchRuntime._row(release,lane)
            need(row["owner"]==owner and row["integrity"]=="verified" and type(row["latest_migration"]) is int)
            rows[store]={"owner":owner,"service_version":provider["version"],"expected_migration":row["latest_migration"]}
        plan={"schema_version":1,"profile":"test","operation":"create-new-empty-owning-store-lab","profile_sha256":profile_sha,
              "host_binding_sha256":host_sha,"current_manifest_sha256":expected,"current_sequence":manifest["sequence"],
              "stores":rows,"existing_data_copied":False,"active_generation_changes":False,"production_authorized":False}
        return {"status":"reviewed-test-database-lab-preview","plan":plan,"plan_sha256":sha256(encode_canonical(plan)).hexdigest(),"created":False}


def create(profile_path,profile_sha,host_sha,expected,plan_sha,output,*,clock=time):
    try:return _create(profile_path,profile_sha,host_sha,expected,plan_sha,output,clock=clock)
    except (subprocess.SubprocessError,sqlite3.Error,ValueError,KeyError,TypeError,OSError,RuntimeError) as exc:
        raise ReleaseError("Independent TEST database lab denied; no completed receipt") from None


def _create(profile_path,profile_sha,host_sha,expected,plan_sha,output,*,clock=time):
    review=preview(profile_path,profile_sha,host_sha,expected,clock=clock)
    need(type(plan_sha) is str and HEX.fullmatch(plan_sha) and review["plan_sha256"]==plan_sha)
    path,profile,key,root,host,cache,marker=_profile(profile_path,profile_sha,host_sha)
    output=Path(output).absolute();parent=_root(output.parent)
    need(output.parent==parent and output.name not in ("",".","..") and disjoint(output,root)
         and all(disjoint(output,p) for p in (path.parent,profile.baseline,profile.trusted,profile.cert,profile.key)))
    with _locked(host/"connected-session.lock"),_locked(host/"update.lock"):
        journal,release,manifest,state=_current(profile,key,host,cache,marker,expected,clock)
        need(profile_digest(path)==profile_sha and _exact(profile.trusted,profile.trusted_sha,32)==key
             and manifest["sequence"]==review["plan"]["current_sequence"])
        before=private_read(host,"state.json",8192)
        # Exclusive new directory; no reset, reuse, copy, or deletion.
        output.mkdir(mode=0o700,exist_ok=False);sync_dir(parent)
        write_new(output/"creation-plan.json",encode_canonical(review["plan"]));write_new(output/"test-config.json",CONFIG)
        write_new(output/"lab.lock",b"")
        rows={}
        for lane,(owner,_,store) in SERVICES.items():
            if store is None:continue
            entry=review["plan"]["stores"][store];row=DiagnosticBenchRuntime._row(release,lane)
            need(row["version"]==entry["service_version"] and not (output/store).exists())
            args=[sys.executable,"-E",str(release/row["name"]),"--foundation-candidate",str(release),"--config",str(output/"test-config.json"),"--store-root",str(output/store)]
            subprocess.run([*args,"migrate"],cwd=output,capture_output=True,check=True,timeout=40)
            ready=json.loads(subprocess.run([*args,"doctor"],cwd=output,capture_output=True,check=True,timeout=40).stdout)
            f=DiagnosticBenchRuntime._row(release,DiagnosticBenchRuntime._foundation_lane(release,lane))["version"]
            need(ready.get("ready") is True and (ready.get("service"),ready.get("version"),ready.get("foundation_version"))==(owner,row["version"],f))
            db=_root(output/store)/(store+".sqlite3");info=_private(db,stat.S_ISREG);need(100<=info.st_size<=LIMIT)
            with _connect(db) as conn:
                schema=schema_digest(conn);verify_connection(conn,owner,schema);image=_image(conn)
                count,first,latest=conn.execute("SELECT count(*),coalesce(min(number),0),coalesce(max(number),0) FROM lfc_schema_migrations").fetchone()
                need(type(count) is int and first==(1 if count else 0) and count==latest==entry["expected_migration"] and 0<=count<=1000)
            rows[store]={"owner":owner,"service_version":row["version"],"integrity":"verified","schema_sha256":schema,
                         "applied_migrations":count,"snapshot_bytes":len(image),"snapshot_sha256":sha256(image).hexdigest()}
        need(profile_digest(path)==profile_sha and private_read(host,"state.json",8192)==before and private_read(host,"host-binding.json",4096)==marker
             and journal._existing(state["current"])==(release,manifest))
        receipt={"schema_version":2,"profile":"test","status":"created-independent-test-ownership-lab","plan_sha256":plan_sha,
                 "current_sequence":manifest["sequence"],"stores":rows,"existing_data_copied":False,"active_generation_changes":False,
                 "operations_enabled":False,"production_authorized":False}
        write_new(output/"creation-receipt.json",encode_canonical(receipt));sync_dir(output)
        return {"status":receipt["status"],"receipt_sha256":sha256(encode_canonical(receipt)).hexdigest(),"stores":{n:{k:v for k,v in r.items() if k not in ("schema_sha256","snapshot_sha256")} for n,r in rows.items()},"created":True,"active_generation_changes":False,"production_authorized":False}
