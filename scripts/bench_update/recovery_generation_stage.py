"""Reviewed inert v3 recovery generation. Existing v2 journal stays sole selector.

No pending selection, runtime mount, activation, rollback, or physical operation.
Only the exact locally reviewed cohort and independent signed trust are accepted.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from hashlib import sha256
from time import time
import os
from lfc_foundation.ecosystem.engine import write_new,sync_dir
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST,verify_release,ReleaseError
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import decode_canonical,encode_canonical
from .atomic_publish import publish_no_replace
from .ci_gate import verify_ci
from .cache import CHANNEL
from .credential_generation_validation import verify_committed
from .credential_migration_preview import _pins,_history
from .migration_preview import _check,_snapshot,_digest,_connect,_rows,_schema_rows
from .migration_generation import store_state
from .operator_status import _binding,_ExistingJournal,_locked,_root
from .persistent_runtime import CONFIG,private_read
from .recovery_migration_preview import SOURCE,TARGET,STORES,STAFF_TABLES,REG_TABLES,_reviewed_copies,_keys,_plan

V3_TARGET={
    **{lane:pin for lane,pin in SOURCE.items() if lane.startswith("foundation-") or lane.startswith("owner-") and lane!="owner-service"},
    "staff-service":("0.1.0-dev.38",TARGET["staff-service"][1]),
    "registration-service":("0.1.0-dev.33",TARGET["registration-service"][1]),
    "website-service":("0.1.0-dev.38",TARGET["website-service"][1]),
    "owner-service":("0.1.0-dev.36",TARGET["owner-service"][1]),
    "staff-windows":("0.1.0-dev.33","778a4629842bd46cab5ce2be2a20ddc6c93349315b8ce993d413210b40df9d85"),
    "attendee-staff-android":("0.1.0-dev.29","d1ef20a1b38a8337f3ad34fc8bf64bb5f633cbd2946dd85dd51516d875c61538"),
}
V3_COMMITS={
    "foundation-core":"d57bba659e6f349414e3659c346775a4575e848f",
    "foundation-shared":"d57bba659e6f349414e3659c346775a4575e848f",
    "foundation-legacy-core":"b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8",
    "foundation-legacy-shared":"b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8",
    "staff-service":"5b6a30d5662fcb7780d3bc99b01dc9a5f6e81ed5",
    "registration-service":"9faeff7fd8e13e17b60ad57b1bbc36d3635d2f5e",
    "website-service":"9924de30595cb254a8def74e44d948ad858ec100",
    "owner-service":"fd546449d7a56fa34b439e9d8c7f1c6ce29c34f4",
    "staff-windows":"ac4d74912201eb1c83331f5bd2c2e6047d6cabb2",
    "attendee-staff-android":"c71734a7d35a34700d1076fc85d1827704ea9353",
    "owner-windows":"b8e90b513b21b0f1dc837bebeea98e062ad0098e",
    "owner-android":"b8e90b513b21b0f1dc837bebeea98e062ad0098e",
}
TRANSITION="recovery-schema-19-14"


def _candidate(candidate,key,host,expected,p256,p256_sha,policy,policy_sha,evidence,evidence_signature,reader,clock):
    from ecosystem_release import verify
    _check(type(key) is bytes and len(key)==32 and type(p256) is bytes and len(p256)==65
           and _digest(p256)==p256_sha and _digest(policy)==policy_sha)
    candidate=_root(candidate)
    raw=read_artifact(candidate,"manifest.json",MAX_MANIFEST);_check(_digest(raw)==expected)
    manifest=verify_release(raw,read_artifact(candidate,"manifest.ed25519",64),key,channel=CHANNEL,host_platform=host,clock=clock)
    _pins(manifest,V3_TARGET)
    _check({r["id"]:r["source_commit"] for r in manifest["artifacts"]}==V3_COMMITS)
    # The standard full graph/artifact/receipt verification uses independently
    # supplied public trust, not the candidate's self-described key.
    with TemporaryDirectory(prefix="lfc-v3-public-trust-",dir="/tmp") as td:
        ed=Path(td)/"ed.pub";companion=Path(td)/"p256.pub"
        write_new(ed,key);write_new(companion,p256)
        verify(candidate,ed,CHANNEL,host,require_native_receipts=True,p256_key=companion,require_p256=True)
    _check(verify_ci(policy,evidence,evidence_signature,key,raw,reader) is True)
    _check(read_artifact(candidate,"manifest.json",MAX_MANIFEST)==raw)
    return manifest


def _source(root,cache,key,host,expected,anchor,clock):
    _binding(root,cache,key,host)
    journal=_ExistingJournal(root,key,host,clock);state=journal.state()
    _check(state["current"] is not None and state["pending"] is None and not state["blocked"])
    current,manifest=journal._existing(state["current"]);_pins(manifest,SOURCE)
    _check(set(r["id"] for r in manifest["artifacts"])==set(SOURCE))
    proof=verify_committed(root,cache,key,host,current,anchor,clock=clock)
    _check(proof["committed"] and not proof["pending"] and proof["selected_manifest_sha256"]==expected)
    gen=proof["generation"];backup=private_read(gen,"backup-key.bin",32)
    _check(len(backup)==32 and _digest(private_read(gen,"generation-evidence.json",8192))==anchor)
    return state,proof,gen,backup


def _name(manifest):return f"g-{manifest['sequence']:010d}-{manifest['release_id']}"


def _bound(checked,manifest,target,anchor,proof,gen,backup,root,policy_sha,evidence,p256_sha):
    return _bound_values(checked,manifest,target,anchor,proof,gen,backup,root,policy_sha,_digest(evidence),p256_sha,"inert")


def _bound_values(state,manifest,target,anchor,proof,gen,backup,root,policy_sha,evidence_sha,p256_sha,phase):
    from .generation_validation import _sha
    _check(all(_sha(d) for d in (policy_sha,evidence_sha,p256_sha)))
    if phase=="inert":_check(manifest["sequence"]>state["highwater"])
    elif phase=="pending":_check(manifest["sequence"]==state["highwater"])
    elif phase=="committed":_check(manifest["sequence"]<=state["highwater"])
    else:_check(False)
    schemas={n:r["schema_sha256"] for n,r in proof["target_stores"].items()}
    source={n:_snapshot(gen,n,owner,schemas[n]) for n,owner in STORES.items()}
    projection=store_state(source,schemas)
    _check(_digest(encode_canonical({n:[r["schema_sha256"],r["store_sha256"]] for n,r in projection.items()}))==proof["selected_continuity"])
    _,tag,_=_keys(backup,anchor);_,plan=_plan(gen,tag)
    return {"schema_version":3,"profile":"test","transition":TRANSITION,"generation_id":_name(manifest),
            "source_generation_id":gen.name,"source_manifest_sha256":proof["selected_manifest_sha256"],
            "source_continuity_sha256":proof["selected_continuity"],
            "credential_anchor_manifest_sha256":proof["target_manifest_sha256"],"credential_anchor_evidence_sha256":anchor,
            "source_backup_key_sha256":_digest(backup),"source_stores":projection,
            "target_manifest_sha256":target,"host_binding_sha256":_digest(private_read(root,"host-binding.json",4096)),
            "training_plan_sha256":_digest(plan),"ci_policy_sha256":policy_sha,"ci_evidence_sha256":evidence_sha,
            "native_p256_key_sha256":p256_sha,"activation_authorized":False}


def _marker(row):
    return {"schema_version":1,"profile":"test","bootstrap_manifest_sha256":row["target_manifest_sha256"],
            "host_binding_sha256":row["host_binding_sha256"],"schemas":{n:r["schema_sha256"] for n,r in row["target_stores"].items()}}


def stage(root,cache,key,host,candidate,expected_current,anchor,expected_target,expected_continuity,*,
          p256,p256_sha,policy,policy_sha,evidence,evidence_signature,reader,confirm_test_generation=False,clock=time):
    """Publish only an inert exact generation after independently reviewed copy continuity."""
    _check(confirm_test_generation is True)
    root,cache,candidate=map(_root,(root,cache,candidate))
    manifest=_candidate(candidate,key,host,expected_target,p256,p256_sha,policy,policy_sha,evidence,evidence_signature,reader,clock)
    with _reviewed_copies(root,cache,key,host,candidate,expected_current,anchor,clock=clock) as copy:
        state,proof,gen,backup=_source(root,cache,key,host,expected_current,anchor,clock)
        _check(copy.report["source_continuity_sha256"]==expected_continuity==proof["selected_continuity"])
        row=_bound(state,manifest,expected_target,anchor,proof,gen,backup,root,policy_sha,evidence,p256_sha)
        parent=_root(root/"generations");destination=parent/row["generation_id"]
        _check(not destination.exists() and not destination.is_symlink())
        schemas={n:r["target_schema_sha256"] for n,r in copy.report["stores"].items()}
        images={n:_snapshot(copy.root,n,owner,schemas[n]) for n,owner in STORES.items()}
        row["target_stores"]=store_state(images,schemas)
        _check(all(row["target_stores"][n]["store_sha256"]==copy.report["stores"][n]["target_store_sha256"] for n in STORES))
        with TemporaryDirectory(prefix=".recovery-v3-",dir=parent) as td:
            work=Path(td)
            for n,image in images.items():
                directory=work/n;directory.mkdir(mode=0o700);write_new(directory/(n+".sqlite3"),image);sync_dir(directory)
            write_new(work/"test-config.json",CONFIG)
            _,tag,_=_keys(backup,anchor);name,plan=_plan(gen,tag);write_new(work/name,plan)
            _check(_plan(work,tag)==(name,plan))
            fresh=os.urandom(32);_check(fresh!=backup)
            write_new(work/"backup-key.bin",fresh);row["target_backup_key_sha256"]=_digest(fresh)
            (work/"backups").mkdir(mode=0o700);sync_dir(work/"backups")
            marker=encode_canonical(_marker(row));raw=encode_canonical(row)
            write_new(work/"runtime-marker.json",marker);write_new(work/"generation-evidence.json",raw)
            sync_dir(work)
            # Verify target trust again and source snapshots under both locks,
            # before the exclusive publication. Never update the journal.
            _check(_candidate(candidate,key,host,expected_target,p256,p256_sha,policy,policy_sha,evidence,evidence_signature,reader,clock)==manifest)
            copy.recheck()
            _check(all(_snapshot(work,n,owner,schemas[n])==images[n] for n,owner in STORES.items()))
            _check(private_read(work,"backup-key.bin",32)==fresh and private_read(work,"test-config.json",1024)==CONFIG
                   and private_read(work,"runtime-marker.json",2048)==marker and private_read(work,"generation-evidence.json",8192)==raw)
            publish_no_replace(work,destination)
        return {"schema_version":3,"profile":"test","status":"verified-inert-recovery-generation",
                "generation_id":row["generation_id"],"generation_evidence_sha256":sha256(raw).hexdigest(),
                "source_continuity_sha256":expected_continuity,"target_manifest_sha256":expected_target,
                "activation_authorized":False}


def verify_staged(root,cache,key,host,candidate,expected_current,anchor,expected_target,expected_evidence,*,
                  p256,p256_sha,policy,policy_sha,evidence,evidence_signature,reader,clock=time):
    """Recheck an inert v3 only while exact v2 is current, no selector relaxation."""
    root,cache,candidate=map(_root,(root,cache,candidate))
    _check(all(a!=b and a not in b.parents and b not in a.parents for a,b in ((root,cache),(root,candidate),(cache,candidate))))
    with _locked(root/"connected-session.lock"),_locked(root/"update.lock"):
        manifest=_candidate(candidate,key,host,expected_target,p256,p256_sha,policy,policy_sha,evidence,evidence_signature,reader,clock)
        state,proof,gen,backup=_source(root,cache,key,host,expected_current,anchor,clock)
        bound=_bound(state,manifest,expected_target,anchor,proof,gen,backup,root,policy_sha,evidence,p256_sha)
        target=_root(root/"generations"/bound["generation_id"])
        raw=private_read(target,"generation-evidence.json",8192);_check(_digest(raw)==expected_evidence)
        row=decode_canonical(raw)
        _check(type(row) is dict and set(row)==set(bound)|{"target_stores","target_backup_key_sha256"}
               and all(row[k]==v for k,v in bound.items()))
        stores=row["target_stores"];_check(type(stores) is dict and set(stores)==set(STORES))
        schemas={n:r["schema_sha256"] for n,r in stores.items()}
        images={n:_snapshot(target,n,owner,schemas[n]) for n,owner in STORES.items()}
        _check(store_state(images,schemas)==stores)
        for n in ("staff","reg"):_check(schemas[n]!=bound["source_stores"][n]["schema_sha256"])
        _check(stores["website"]==bound["source_stores"]["website"])
        for n,added,applied in (("staff",STAFF_TABLES,[19]),("reg",REG_TABLES,[14])):
            with _connect(gen/n/(n+".sqlite3")) as before,_connect(target/n/(n+".sqlite3")) as after:
                old,new=_rows(before),_rows(after)
                _check(set(new)-set(old)==added and all(new[k]==v for k,v in old.items()) and all(new[k][1]==0 for k in added))
                old_ddl,new_ddl=_schema_rows(before),_schema_rows(after)
                _check(all(r in new_ddl for r in old_ddl) and {(r[0],r[1],r[2]) for r in new_ddl if r not in old_ddl}=={("table",t,t) for t in added})
                old_history,new_history=_history(before),_history(after)
                _check(new_history[:len(old_history)]==old_history and [r[0] for r in new_history[len(old_history):]]==applied)

        fresh=private_read(target,"backup-key.bin",32);_check(len(fresh)==32 and fresh!=backup and _digest(fresh)==row["target_backup_key_sha256"])
        _,tag,_=_keys(backup,anchor);_check(_plan(target,tag)==_plan(gen,tag))
        _check(private_read(target,"runtime-marker.json",2048)==encode_canonical(_marker(row))
               and private_read(target,"test-config.json",1024)==CONFIG and not any(_root(target/"backups").iterdir()))
        _check(_source(root,cache,key,host,expected_current,anchor,clock)==(state,proof,gen,backup))
        return {"schema_version":3,"profile":"test","status":"verified-inert-recovery-generation",
                "generation_id":bound["generation_id"],"generation_evidence_sha256":expected_evidence,
                "source_continuity_sha256":bound["source_continuity_sha256"],"target_manifest_sha256":expected_target,
                "activation_authorized":False}
