"""Exact two-provider TEST credential-schema rehearsal, no staging or activation."""
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
import json
import subprocess
import sys

from lfc_foundation.ecosystem.bench import SERVICES
from lfc_foundation.ecosystem.engine import write_new
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST,verify_release
from lfc_foundation.recovery.health import schema_digest,verify_connection
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import decode_canonical,encode_canonical
from .cache import CHANNEL
from .connected_runtime import connected_arguments
from .local_bootstrap import require_no_local_bootstrap
from .migration_generation import store_state,stage_images
from .generation_validation import _retained_source
from .migration_preview import _check,_connect,_digest,_image,_rows,_schema_rows,_snapshot
from .operator_status import _binding,_ExistingJournal,_locked,_root
from .persistent_runtime import CONFIG,private_read
from .reviewed_adapter import SELECTOR,verify_successor

# Independently reviewed host-only cohorts, not a generic SQL/migration dispatcher.
TARGET={
    "foundation-core":("0.1.0-dev.65","b3e72c21090a9852e17a48b9a8ca8f65694b5616e54a7134ebee353ef0babfe1"),
    "foundation-shared":("0.1.0-dev.65","af000cbf2aa62a6a3c876aabf6d8627789a939cc8aab72aee8a9061b9972be63"),
    "staff-service":("0.1.0-dev.36","ceddd640162f17752171c68ce95f3a22144e5e0de970d3ea9ebc67448a005b30"),
    "registration-service":("0.1.0-dev.30","ef6d6b39f4c373c7c136a0007e4793b250b05b004c7a6f4354f1e22eb406c91d"),
    "website-service":("0.1.0-dev.33","62baf37cc935ab7b1e94ee419c6adc1b67f7872eb823a8aace52e19f03666b45"),
    "owner-service":("0.1.0-dev.31","9b4f8fc0b8208ac06e87e897ddd07731a34cc5db31f700563ae5b7c8474b0c05"),
}
REVIEWED_SOURCE={
    **{lane:pin for lane,pin in TARGET.items() if lane.startswith("foundation-")},
    "staff-service":("0.1.0-dev.33","9e412c6955d6fbda0f8d8a02f10b95747f87e04294aa6e448698d5f105d0312e"),
    "registration-service":("0.1.0-dev.29","0338c008f6fcc720689b48dadba6f0eff520b5a3f670444166d26088144e4205"),
    "website-service":("0.1.0-dev.32","78f1f0108949109daff79454b1be2d35b062ea68a568f5e5b56b49f2864eed09"),
    "owner-service":("0.1.0-dev.30","f245e8096960efc4e5dea4307cf59061c8c616972408c1bb41bffed3acb5fe7c"),
}
STAFF_TABLES={"staff_local_credentials","staff_local_access","staff_local_budget","staff_local_events","staff_local_password_events"}
REG_TABLES={"attendee_local_credentials","attendee_local_access","attendee_local_budget","attendee_local_events"}


def _pins(manifest,pins):
    rows={r["id"]:r for r in manifest["artifacts"]}
    _check(all((rows[lane]["version"],rows[lane]["sha256"])==pin for lane,pin in pins.items()))


def _candidate(path,key,host,expected,*,known_good=False):
    raw=read_artifact(path,"manifest.json",MAX_MANIFEST)
    _check(_digest(raw)==expected)
    result=verify_release(raw,read_artifact(path,"manifest.ed25519",64),key,channel=CHANNEL,host_platform=host,known_good=known_good)
    digest,args=connected_arguments(path)
    _check(digest==expected and args[1]==SELECTOR)
    _pins(result,TARGET)
    return result


def _history(conn):
    return conn.execute("SELECT number,checksum,applied_at FROM lfc_schema_migrations ORDER BY number").fetchall()


def _review_copy(working,release,rows,config,store,owner,old_schema,image,old_number,applied,tables,index):
    copied=working/store;copied.mkdir(mode=0o700);db=copied/(store+".sqlite3")
    write_new(db,image)
    with _connect(db) as conn:
        verify_connection(conn,owner,old_schema)
        before,ddl,history=_rows(conn),_schema_rows(conn),_history(conn)
        if old_number is not None:_check([r[0] for r in history]==list(range(1,old_number+1)))
    lane={"staff":"staff-service","reg":"registration-service","website":"website-service"}[store]
    argv=[sys.executable,"-E",str(release/rows[lane]["name"]),"--foundation-candidate",str(release),
          "--config",str(config),"--store-root",str(copied)]
    if applied:
        migrated=subprocess.run([*argv,"migrate"],stdin=subprocess.DEVNULL,capture_output=True,timeout=45)
        _check(migrated.returncode==0 and json.loads(migrated.stdout)["applied"]==applied)
    doctor=subprocess.run([*argv,"doctor"],stdin=subprocess.DEVNULL,capture_output=True,timeout=45)
    _check(doctor.returncode==0 and json.loads(doctor.stdout)["ready"] is True)
    with _connect(db) as conn:
        new_schema=schema_digest(conn);verify_connection(conn,owner,new_schema)
        after,new_ddl,changed=_rows(conn),_schema_rows(conn),_history(conn)
        _check(set(after)-set(before)==tables and all(after[t]==v for t,v in before.items()))
        _check(all(after[t][1]==0 for t in tables) and all(r in new_ddl for r in ddl))
        additions={("table",t,t) for t in tables}
        if index is not None:additions.add(index)
        _check({(r[0],r[1],r[2]) for r in new_ddl if r not in ddl}==additions)
        _check(changed[:len(history)]==history and [r[0] for r in changed[len(history):]]==applied)
        _check((new_schema!=old_schema)==bool(applied))
        content=_image(conn)
        return {"migrations":applied,"previous_schema_sha256":old_schema,"target_schema_sha256":new_schema,
                "source_store_sha256":_digest(image),"target_store_sha256":_digest(content),
                "original_rows_preserved":True,"added_tables_empty":True},content


def preview(root,cache,key,host,candidate,expected_current,expected_candidate,*,expected_source_state=None):
    """Read exact bound source, rehearse Staff and optional Reg migrations on copies."""
    _check(type(key) is bytes and len(key)==32)
    require_no_local_bootstrap(root)
    root,cache,candidate=_root(root),_root(cache),_root(candidate)
    _check(all(a!=b and a not in b.parents and b not in a.parents
               for a,b in ((root,candidate),(cache,candidate),(root,cache))))
    with _locked(root/"connected-session.lock"),_locked(root/"update.lock"):
        require_no_local_bootstrap(root)
        _binding(root,cache,key,host)
        journal_raw=private_read(root,"state.json",8192)
        journal=_ExistingJournal(root,key,host,time);state=journal.state()
        _check(state["current"] is not None and state["pending"] is None and not state["blocked"])
        previous,old=journal._existing(state["current"])
        digest,args=connected_arguments(previous)
        _check(digest==expected_current)
        if args[1]=="round2-role":
            # The immutable historical selector validates the exact reviewed
            # F62/Staff32/Reg27/Website29/Owner26 source cohort.
            _check(next(r for r in old["artifacts"] if r["id"]=="staff-service")["version"]=="0.1.0-dev.32")
            _check(next(r for r in old["artifacts"] if r["id"]=="registration-service")["version"]=="0.1.0-dev.27")
            reg_old,reg_applied=12,[13]
        else:
            _check(args[1]==SELECTOR);_pins(old,REVIEWED_SOURCE)
            reg_old,reg_applied=13,[]
        target=_candidate(candidate,key,host,expected_candidate)
        _check(target["sequence"]>old["sequence"]);verify_successor(old,target)
        binding_raw=private_read(root,"host-binding.json",4096)
        binding=decode_canonical(binding_raw)
        initial,_=_retained_source(journal,binding["bootstrap_manifest_sha256"])
        _,initial_args=connected_arguments(initial)
        # This command deliberately cannot act on a journal-selected linked
        # generation. Never read the obsolete original root as live data.
        _check(initial_args[1] in ("round2-role",SELECTOR))
        runtime=_root(binding["runtime_root"])
        _check(runtime!=candidate and runtime not in candidate.parents and candidate not in runtime.parents)
        marker=private_read(runtime,"runtime-marker.json",2048);schemas=decode_canonical(marker)["schemas"]
        config_raw=private_read(runtime,"test-config.json",1024);_check(config_raw==CONFIG)
        backup=private_read(runtime,"backup-key.bin",32);_check(len(backup)==32)
        stores={store:owner for owner,_,store in SERVICES.values() if store}
        images={store:_snapshot(runtime,store,owner,schemas[store]) for store,owner in stores.items()}
        source=store_state(images,schemas)
        source_sha=_digest(encode_canonical(source))
        staging=expected_source_state is not None
        if staging:_check(source_sha==expected_source_state and target["sequence"]>state["highwater"])
        with TemporaryDirectory(prefix="lfc-credential-migration-preview-") as td:
            working=Path(td);release=working/"candidate";release.mkdir(mode=0o700)
            rows={r["id"]:r for r in target["artifacts"]}
            for lane in ("foundation-core","foundation-shared","foundation-legacy-core","foundation-legacy-shared",
                         "staff-service","registration-service","website-service","owner-service"):
                row=rows[lane];raw=read_artifact(candidate,row["name"],row["size"])
                _check(len(raw)==row["size"] and _digest(raw)==row["sha256"])
                write_new(release/row["name"],raw)
            config=working/"test-config.json";write_new(config,config_raw)
            reviews={};target_images={};target_schemas={}
            for store,old_number,applied,tables,index in (
                ("staff",16,[17,18],STAFF_TABLES,("index","staff_local_access_actor","staff_local_access")),
                ("reg",reg_old,reg_applied,REG_TABLES if reg_applied else set(),("index","attendee_local_access_scope","attendee_local_access") if reg_applied else None),
                ("website",None,[],set(),None)):
                review,content=_review_copy(working,release,rows,config,store,stores[store],schemas[store],images[store],
                                            old_number,applied,tables,index)
                reviews[store]=review
                if not applied:_check(content==images[store])
                target_images[store]=content;target_schemas[store]=review["target_schema_sha256"]
            def recheck():
                _check(all(_snapshot(runtime,store,owner,schemas[store])==images[store] for store,owner in stores.items()))
                _check(private_read(root,"state.json",8192)==journal_raw and private_read(root,"host-binding.json",4096)==binding_raw and
                       private_read(runtime,"runtime-marker.json",2048)==marker and private_read(runtime,"test-config.json",1024)==config_raw and
                       private_read(runtime,"backup-key.bin",32)==backup and journal._existing(state["current"])==(previous,old) and
                       _candidate(candidate,key,host,expected_candidate)==target)
                require_no_local_bootstrap(root)
            recheck()
            stage=None
            if staging:
                stage=stage_images(root,target,release,expected_current,expected_candidate,_digest(binding_raw),_digest(backup),
                                   images,schemas,target_images,target_schemas,_snapshot,recheck,credential_transition=True)
        return {"profile":"test","operation":"isolated-credential-migration-preview" if stage is None else "isolated-credential-generation-stage",
                "status":"verified-copy-only" if stage is None else "staged-not-activated",
                "current_manifest_sha256":expected_current,"candidate_manifest_sha256":expected_candidate,
                "source_state_sha256":source_sha,"source_stores":source,"reviews":reviews,"staged_generation":stage,
                "original_stores_preserved":True,"candidate_sequence_consumed":target["sequence"]<=state["highwater"],
                "activation_authorized":False,"github_actions_authorized":False}
