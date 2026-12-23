"""Local read-only exact Registration12→13 TEST rehearsal; no staging or activation."""
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
import json
import subprocess
import sys

from lfc_foundation.ecosystem.bench import SERVICES
from lfc_foundation.ecosystem.engine import write_new
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST, verify_release
from lfc_foundation.recovery.health import schema_digest, verify_connection
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import decode_canonical, encode_canonical
from .cache import CHANNEL
from .connected_runtime import connected_arguments
from .local_bootstrap import require_no_local_bootstrap
from .migration_generation import store_state
from .migration_preview import _check, _connect, _digest, _image, _rows, _schema_rows, _snapshot
from .operator_status import _binding, _ExistingJournal, _locked, _root
from .persistent_runtime import CONFIG, private_read
from .reviewed_adapter import SELECTOR, verify_successor

REG29 = "0338c008f6fcc720689b48dadba6f0eff520b5a3f670444166d26088144e4205"
REG28 = "9889b0d6a5a38534efb9277ffdb67d6366622800af11f4e3d1e0474bbf209a19"
TABLES = {"attendee_local_credentials", "attendee_local_access", "attendee_local_budget", "attendee_local_events"}
ADDITIONS = {("table", t, t) for t in TABLES} | {("index", "attendee_local_access_scope", "attendee_local_access")}


def _candidate(path, key, host, expected):
    raw = read_artifact(path, "manifest.json", MAX_MANIFEST)
    _check(_digest(raw) == expected)
    result = verify_release(raw, read_artifact(path, "manifest.ed25519", 64), key,
                            channel=CHANNEL, host_platform=host)
    digest, args = connected_arguments(path)
    _check(digest == expected and args[1] == SELECTOR)
    return result


def _reg_pin(manifest, version, checksum):
    row = next(r for r in manifest["artifacts"] if r["id"] == "registration-service")
    _check(row["version"] == version and row["sha256"] == checksum)


def _migrate_copy(target, candidate, original, config_raw):
    with TemporaryDirectory(prefix="lfc-reg-migration-preview-") as td:
        working = Path(td)
        copied = working/"reg"; copied.mkdir(mode=0o700)
        db = copied/"reg.sqlite3"; write_new(db, original)
        with _connect(db) as conn:
            before = _rows(conn); schema_before = _schema_rows(conn)
            migrations = conn.execute("SELECT number,checksum,applied_at FROM lfc_schema_migrations ORDER BY number").fetchall()
            _check([r[0] for r in migrations] == list(range(1, 13)))
        release = working/"candidate"; release.mkdir(mode=0o700)
        rows = {r["id"]:r for r in target["artifacts"]}
        for lane in ("foundation-core", "foundation-shared", "registration-service"):
            row = rows[lane]
            raw = read_artifact(candidate, row["name"], row["size"])
            _check(len(raw) == row["size"] and _digest(raw) == row["sha256"])
            write_new(release/row["name"], raw)
        config = working/"test-config.json"; write_new(config, config_raw)
        cmd = [sys.executable, "-E", str(release/rows["registration-service"]["name"]),
               "--foundation-candidate", str(release), "--config", str(config), "--store-root", str(copied)]
        migration = subprocess.run([*cmd, "migrate"], stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
        _check(migration.returncode == 0 and json.loads(migration.stdout)["applied"] == [13])
        doctor = subprocess.run([*cmd, "doctor"], stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
        _check(doctor.returncode == 0 and json.loads(doctor.stdout)["ready"] is True)
        with _connect(db) as conn:
            new_schema = schema_digest(conn)
            verify_connection(conn, "LFC-Reg-System", new_schema)
            migrated = _image(conn)
            after = _rows(conn)
            _check(set(after)-set(before) == TABLES and all(after[t] == row for t, row in before.items()))
            _check(all(after[t][1] == 0 for t in TABLES))
            schema_after = _schema_rows(conn)
            _check(all(row in schema_after for row in schema_before))
            _check({(r[0],r[1],r[2]) for r in schema_after if r not in schema_before} == ADDITIONS)
            changed = conn.execute("SELECT number,checksum,applied_at FROM lfc_schema_migrations ORDER BY number").fetchall()
            _check(changed[:-1] == migrations and changed[-1][0] == 13)
            return new_schema, _digest(migrated)


def preview(root, cache, key, host, candidate, expected_current, expected_candidate):
    """Hold existing exclusive locks, snapshot all stores, migrate isolated Reg copy."""
    _check(type(key) is bytes and len(key) == 32)
    require_no_local_bootstrap(root)
    root, cache, candidate = _root(root), _root(cache), _root(candidate)
    _check(all(a != b and a not in b.parents and b not in a.parents
               for a,b in ((root,candidate),(cache,candidate),(root,cache))))
    with _locked(root/"connected-session.lock"), _locked(root/"update.lock"):
        require_no_local_bootstrap(root)
        _binding(root, cache, key, host)
        journal_raw = private_read(root, "state.json", 8192)
        journal = _ExistingJournal(root, key, host, time); state = journal.state()
        _check(state["current"] is not None and state["pending"] is None and not state["blocked"])
        previous, old = journal._existing(state["current"])
        digest, args = connected_arguments(previous)
        _check(digest == expected_current and args[1] == SELECTOR)
        _reg_pin(old, "0.1.0-dev.28", REG28)
        target = _candidate(candidate, key, host, expected_candidate)
        _reg_pin(target, "0.1.0-dev.29", REG29)
        _check(target["sequence"] > old["sequence"])
        verify_successor(old, target)
        binding_raw = private_read(root, "host-binding.json", 4096)
        binding = decode_canonical(binding_raw)
        runtime = _root(binding["runtime_root"])
        _check(runtime != candidate and runtime not in candidate.parents and candidate not in runtime.parents)
        marker = private_read(runtime, "runtime-marker.json", 2048)
        schemas = decode_canonical(marker)["schemas"]
        config_raw = private_read(runtime, "test-config.json", 1024)
        _check(config_raw == CONFIG)
        backup = private_read(runtime, "backup-key.bin", 32)
        _check(len(backup) == 32)
        stores = {store:owner for owner,_,store in SERVICES.values() if store}
        images = {store:_snapshot(runtime, store, owner, schemas[store]) for store,owner in stores.items()}
        source = store_state(images, schemas)
        new_schema, target_sha = _migrate_copy(target, candidate, images["reg"], config_raw)
        _check(new_schema != schemas["reg"] and target_sha != _digest(images["reg"]))
        # Recheck exact bound inputs and every source store under the same locks.
        _check(all(_snapshot(runtime, store, owner, schemas[store]) == images[store] for store,owner in stores.items()))
        _check(private_read(root,"state.json",8192) == journal_raw and
               private_read(root,"host-binding.json",4096) == binding_raw and
               private_read(runtime,"runtime-marker.json",2048) == marker and
               private_read(runtime,"test-config.json",1024) == config_raw and
               private_read(runtime,"backup-key.bin",32) == backup and
               journal._existing(state["current"]) == (previous, old) and
               _candidate(candidate, key, host, expected_candidate) == target)
        require_no_local_bootstrap(root)
        return {"profile":"test", "operation":"isolated-registration-migration-preview",
                "status":"verified-copy-only", "migration":13,
                "current_manifest_sha256":expected_current, "candidate_manifest_sha256":expected_candidate,
                "previous_schema_sha256":schemas["reg"], "target_schema_sha256":new_schema,
                "source_store_sha256":_digest(images["reg"]), "target_store_sha256":target_sha,
                "source_state_sha256":_digest(encode_canonical(source)),
                "original_store_preserved":True, "old_rows_preserved":True, "added_tables_empty":True,
                "candidate_sequence_consumed":target["sequence"]<=state["highwater"],
                "activation_authorized":False, "github_actions_authorized":False}
