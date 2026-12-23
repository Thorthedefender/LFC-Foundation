"""Exact local TEST-only additive Staff migration rehearsal, never activation."""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
import json
import re
import sqlite3
import stat
import subprocess
import sys

from lfc_foundation.ecosystem.manifest import (MAX_MANIFEST, ReleaseError, verify_release,
    verify_artifacts, verify_compatibility)
from lfc_foundation.ecosystem.compatibility import verify_service_runtime_pins
from lfc_foundation.ecosystem.engine import write_new
from lfc_foundation.ecosystem.bench import SERVICES
from lfc_foundation.recovery.health import verify_connection, schema_digest
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import decode_canonical, encode_canonical
from .cache import CHANNEL
from .connected_runtime import connected_arguments
from .local_bootstrap import require_no_local_bootstrap
from .operator_status import _binding, _ExistingJournal, _locked, _private, _root
from .persistent_runtime import CONFIG, private_read
from .migration_generation import stage_generation, store_state

LIMIT = 16 * 1024 * 1024
NAME = re.compile(r"[a-z][a-z0-9_]{0,79}")
NEW_TABLES = {"staff_role_change_requests", "staff_role_change_events"}


def _check(condition):
    if not condition:
        raise ReleaseError("Exact test schema transition rehearsal denied")


def _digest(data):
    return sha256(data).hexdigest()


def _connect(path):
    connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)
    connection.execute("PRAGMA query_only=ON")
    connection.execute("PRAGMA trusted_schema=OFF")
    connection.execute("BEGIN")
    return closing(connection)


def _image(connection):
    pages=connection.execute("PRAGMA page_count").fetchone()[0]
    size=connection.execute("PRAGMA page_size").fetchone()[0]
    _check(type(pages) is int and type(size) is int and 0 < pages*size <= LIMIT)
    raw = connection.serialize()
    _check(0 < len(raw) <= LIMIT)
    return raw


def _rows(connection):
    # Compare complete original table data without returning identities or rows.
    # Row hashes include all types, duplicate rows and order-independent content.
    content = {}
    tables = connection.execute("SELECT name,sql FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()
    for name, ddl in tables:
        _check(NAME.fullmatch(name) is not None)
        if name == "lfc_schema_migrations":
            continue
        rows = connection.execute('SELECT * FROM "' + name + '"').fetchall()
        _check(len(rows) <= 100000)
        hashes = sorted(_digest(repr(row).encode("utf-8")) for row in rows)
        content[name] = [ddl, len(rows), _digest(encode_canonical(hashes))]
    return content


def _schema_rows(connection):
    return connection.execute(
        "SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name"
    ).fetchall()


def _candidate(path,key,host,expected):
    raw = read_artifact(path,"manifest.json",MAX_MANIFEST)
    _check(_digest(raw) == expected)
    data = verify_release(raw,read_artifact(path,"manifest.ed25519",64),key,
                          channel=CHANNEL,host_platform=host)
    verify_artifacts(path,data)
    verify_compatibility(read_artifact(path,"compatibility.json",MAX_MANIFEST),data)
    verify_service_runtime_pins(path,data)
    digest,args = connected_arguments(path)
    _check(digest == expected and args[1] == "round2-role")
    return data


def _snapshot(root,store,owner,schema):
    db=_root(root/store)/(store+".sqlite3")
    _check(_private(db,stat.S_ISREG).st_size<=LIMIT)
    with _connect(db) as conn:
        verify_connection(conn,owner,schema)
        return _image(conn)


def preview(root,cache,key,host,candidate,expected_current,expected_candidate,*,expected_source_state=None):
    """Read a bound test host under existing locks; run migration on a disposable copy."""
    _check(type(key) is bytes and len(key)==32)
    require_no_local_bootstrap(root)
    root,cache,candidate = _root(root),_root(cache),_root(candidate)
    _check(all(a!=b and a not in b.parents and b not in a.parents for a,b in
               ((root,candidate),(cache,candidate),(root,cache))))
    # Match ordinary supervisor lock order; do not create any lock or cache.
    with _locked(root/"connected-session.lock"), _locked(root/"update.lock"):
        require_no_local_bootstrap(root)
        _binding(root,cache,key,host)
        _private(root/"state.json",stat.S_ISREG)
        state_bytes=private_read(root,"state.json",8192)
        journal=_ExistingJournal(root,key,host,time);state=journal.state()
        _check(state["current"] is not None and state["pending"] is None and not state["blocked"])
        previous,old=journal._existing(state["current"])
        digest,args=connected_arguments(previous)
        _check(digest==expected_current and args[1]=="round2-department")
        target=_candidate(candidate,key,host,expected_candidate)
        # A consumed sequence may be rehearsed, but cannot be activated.
        _check(target["sequence"]>old["sequence"])
        binding_bytes=private_read(root,"host-binding.json",4096)
        binding=decode_canonical(binding_bytes)
        runtime=_root(binding["runtime_root"])
        _check(candidate!=runtime and candidate not in runtime.parents and runtime not in candidate.parents)
        marker=private_read(runtime,"runtime-marker.json",2048)
        backup_key=private_read(runtime,"backup-key.bin",32)
        _check(len(backup_key)==32)
        schemas=decode_canonical(marker)["schemas"]
        old_schema=schemas["staff"]
        originals={store:_snapshot(runtime,store,owner,schemas[store])
                   for owner,_,store in SERVICES.values() if store}
        source_state=store_state(originals,schemas)
        state_sha=_digest(encode_canonical(source_state))
        staging=expected_source_state is not None
        if staging:
            _check(state_sha==expected_source_state and target["sequence"]>state["highwater"])
        db=_root(runtime/"staff")/"staff.sqlite3"
        _check(_private(db,stat.S_ISREG).st_size<=LIMIT)
        with _connect(db) as conn:
            verify_connection(conn,"LFC-Staff-System",old_schema)
            original=_image(conn)
            _check(original==originals["staff"])
            before=_rows(conn)
            schema_before=_schema_rows(conn)
            migrations=conn.execute("SELECT number,checksum,applied_at FROM lfc_schema_migrations ORDER BY number").fetchall()
            _check([row[0] for row in migrations]==list(range(1,16)))
        with TemporaryDirectory(prefix="lfc-test-migration-preview-") as td:
            working=Path(td)
            copied=working/"staff";copied.mkdir(mode=0o700);copydb=copied/"staff.sqlite3"
            write_new(copydb,original)
            release=working/"candidate";release.mkdir(mode=0o700)
            rows={r["id"]:r for r in target["artifacts"]}
            _check(rows["staff-service"]["version"]=="0.1.0-dev.32")
            _check(next(r for r in old["artifacts"] if r["id"]=="staff-service")["version"]=="0.1.0-dev.31")
            lanes=("foundation-core","foundation-shared","staff-service")
            if staging:lanes+=("foundation-legacy-core","foundation-legacy-shared","registration-service","website-service","owner-service")
            for lane in lanes:
                row=rows[lane];raw=read_artifact(candidate,row["name"],row["size"])
                _check(len(raw)==row["size"] and _digest(raw)==row["sha256"])
                write_new(release/row["name"],raw)
            config=working/"test-config.json";config_raw=private_read(runtime,"test-config.json",1024)
            _check(config_raw==CONFIG);write_new(config,config_raw)
            argv=[sys.executable,"-E",str(release/rows["staff-service"]["name"]),
                  "--foundation-candidate",str(release),"--config",str(config),"--store-root",str(copied)]
            result=subprocess.run([*argv,"migrate"],stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
            _check(result.returncode==0 and json.loads(result.stdout)["applied"]==[16])
            doctor=subprocess.run([*argv,"doctor"],stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
            _check(doctor.returncode==0 and json.loads(doctor.stdout)["ready"] is True)
            with _connect(copydb) as conn:
                new_schema=schema_digest(conn);verify_connection(conn,"LFC-Staff-System",new_schema)
                migrated=_image(conn);target_image_sha=_digest(migrated)
                after=_rows(conn)
                _check(set(after)-set(before)==NEW_TABLES and all(after[t]==v for t,v in before.items()))
                _check(all(after[t][1]==0 for t in NEW_TABLES))
                new_schema_rows=_schema_rows(conn)
                _check(all(r in new_schema_rows for r in schema_before))
                added={(r[0],r[1],r[2]) for r in new_schema_rows if r not in schema_before}
                _check(added=={("table","staff_role_change_requests","staff_role_change_requests"),
                              ("table","staff_role_change_events","staff_role_change_events"),
                              ("index","staff_role_requests_scope","staff_role_change_requests")})
                changed=conn.execute("SELECT number,checksum,applied_at FROM lfc_schema_migrations ORDER BY number").fetchall()
                _check(changed[:-1]==migrations and changed[-1][0]==16)
            # Verify every source store and all bound state again, while locked.
            def recheck():
                _check(all(_snapshot(runtime,store,owner,schemas[store])==originals[store]
                           for owner,_,store in SERVICES.values() if store))
                _check(private_read(root,"state.json",8192)==state_bytes and
                       private_read(runtime,"runtime-marker.json",2048)==marker and
                       private_read(root,"host-binding.json",4096)==binding_bytes)
                _check(private_read(runtime,"test-config.json",1024)==config_raw and
                       private_read(runtime,"backup-key.bin",32)==backup_key)
                _check(journal._existing(state["current"])==(previous,old))
                _check(_candidate(candidate,key,host,expected_candidate)==target)
            recheck()
            stage=None
            if staging:
                stage=stage_generation(root,target,release,expected_current,expected_candidate,
                                       _digest(binding_bytes),_digest(backup_key),originals,schemas,migrated,new_schema,
                                       _snapshot,recheck)
        return {"profile":"test","operation":"isolated-staff-migration-preview" if stage is None else "isolated-store-generation-stage","status":"verified-copy-only" if stage is None else "staged-not-activated",
                "current_manifest_sha256":expected_current,"candidate_manifest_sha256":expected_candidate,
                "migration":16,"previous_schema_sha256":old_schema,"target_schema_sha256":new_schema,
                "source_store_sha256":_digest(original),"target_store_sha256":target_image_sha,
                "original_store_preserved":True,"old_rows_preserved":True,"added_tables_empty":True,
                "candidate_sequence_consumed":target["sequence"]<=state["highwater"],
                "source_stores":source_state,"source_state_sha256":state_sha,
                "staged_generation":stage,
                "activation_authorized":False,"github_actions_authorized":False}
