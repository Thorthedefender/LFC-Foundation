"""Real signed Reg schema 12→13 boundary; synthetic stores and simulated CI only."""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import sqlite3
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"src"), str(ROOT/"scripts"), str(ROOT/"tests")]
from bench_update.cache import CHANNEL, GitHubBenchCache
from bench_update.ci_evidence import digest, prepare, sign
from bench_update.connected_runtime import ConnectedBenchRuntime
from bench_update.local_bootstrap import initialize_local
from bench_update.migration_preview import _rows, _schema_rows
from bench_update.persistent_runtime import PersistentDiagnosticRuntime
from bench_update.supervisor import BenchSupervisor
from connected_bench_supervisor import host_binding, watcher_lock
from ecosystem_release import assemble, verify
from lfc_foundation.ecosystem.manifest import parse_release
from lfc_foundation.values import encode_canonical, new_id
from local_bootstrap_integration import Offline
from bench_update.operator_status import _locked
from provision_test_signing import provision_test_signing
from stable_test_signing_supervisor_integration import HOST, payload
from test_ci_gate import POLICY, Reader
from test_github_bench_release import Source


def readonly(path):
    return closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True))


def seed_reg(db):
    org, event, actor = new_id(), new_id(), new_id()
    event_row = (event, org, "Synthetic continuity event",
                 "2030-01-01T00:00:00.000Z", "2030-01-02T00:00:00.000Z",
                 "published", 1, "1.0.0", "2026-12-23T00:00:00.000Z")
    account_row = (actor, "https://synthetic.invalid", new_id(), "active", 0, 0)
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)", event_row)
        conn.execute("INSERT INTO attendee_accounts VALUES(?,?,?,?,?,?)", account_row)
        conn.commit()
    return event_row, account_row


def assert_rows(conn, rows, version):
    event, account = rows
    assert conn.execute("SELECT * FROM event_refs WHERE event_id=?", (event[0],)).fetchone() == event
    assert conn.execute("SELECT * FROM attendee_accounts WHERE actor_id=?", (account[0],)).fetchone() == account
    assert [row[0] for row in conn.execute("SELECT number FROM lfc_schema_migrations ORDER BY number")] == list(range(1, version+1))
    assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert conn.execute("PRAGMA foreign_key_check").fetchone() is None


def copy_migration(second, db, rows, config, isolated):
    before = digest(db.read_bytes())
    isolated.mkdir(mode=0o700)
    copied = isolated/"reg.sqlite3"
    with readonly(db) as src, closing(sqlite3.connect(copied)) as dst:
        assert_rows(src, rows, 12)
        before_rows, before_schema = _rows(src), _schema_rows(src)
        migration_history = src.execute('SELECT * FROM lfc_schema_migrations ORDER BY number').fetchall()
        src.backup(dst)
        assert_rows(dst, rows, 12)
    copied.chmod(0o600)
    manifest = parse_release((second/"manifest.json").read_bytes())
    reg = next(row for row in manifest["artifacts"] if row["id"] == "registration-service")
    cmd = [sys.executable, str(second/reg["name"]), "--foundation-candidate", str(second),
           "--config", str(config), "--store-root", str(isolated)]
    migration = subprocess.run([*cmd, "migrate"], check=True, capture_output=True, timeout=45)
    assert json.loads(migration.stdout)["applied"] == [13]
    print("Owning copy-only migration applied exactly migration 13.")
    subprocess.run([*cmd, "doctor"], check=True, capture_output=True, timeout=45)
    with readonly(copied) as conn:
        assert_rows(conn, rows, 13)
        tables = {"attendee_local_credentials", "attendee_local_access", "attendee_local_budget", "attendee_local_events"}
        after_rows = _rows(conn)
        assert set(after_rows)-set(before_rows) == tables
        assert all(after_rows[t] == row for t, row in before_rows.items())
        assert all(after_rows[t][1] == 0 for t in tables)
        after_schema = _schema_rows(conn)
        assert all(row in after_schema for row in before_schema)
        added = {(r[0], r[1], r[2]) for r in after_schema if r not in before_schema}
        assert added == {("table", t, t) for t in tables} | {("index", "attendee_local_access_scope", "attendee_local_access")}
        assert conn.execute('SELECT * FROM lfc_schema_migrations ORDER BY number').fetchall()[:-1] == migration_history
    assert digest(db.read_bytes()) == before
    with readonly(db) as conn:
        assert_rows(conn, rows, 12)


def run(old_recipe, new_recipe):
    with TemporaryDirectory(prefix="lfc-reg29-boundary-", dir="/tmp") as td:
        root = Path(td)
        private = root/"signers"
        pins = provision_test_signing(private, confirm_test_only=True)
        pub, p256 = private/"release-ed25519.pub", private/"native-p256.pub"
        ed_key, p_key = private/"release-ed25519.seed", private/"native-p256.scalar"
        ed_digest = pins["ed25519_public_sha256"]
        opts = {"test_ed25519_key": ed_key, "test_ed25519_public_sha256": ed_digest,
                "test_p256_key": p_key, "test_p256_public_sha256": pins["p256_public_sha256"]}
        first, second = root/"old", root/"new"
        for sequence, recipe, directory in ((1, old_recipe, first), (2, new_recipe, second)):
            assemble(recipe, directory, CHANNEL, HOST, sequence, **opts)
            verify(directory, pub, CHANNEL, HOST, require_native_receipts=True, p256_key=p256, require_p256=True)
        first_files, second_files = payload(first), payload(second)
        first_sha, second_sha = (digest(files["manifest.json"]) for files in (first_files, second_files))
        cert, key = root/"tls-cert.pem", root/"tls-key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
                        "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=synthetic-schema-test",
                        "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:TRUE"],
                       check=True, capture_output=True, timeout=20)
        key.chmod(0o600)
        trusted = pub.read_bytes()
        # First prove the new group succeeds from an empty isolated root.
        fresh_cache = GitHubBenchCache(root/"fresh-cache", Offline(), trusted, HOST)
        outcome, report = initialize_local(fresh_cache, second, second_sha, ed_digest, root/"fresh-host", root/"fresh-runtime", cert, key)
        assert outcome == "activated" and report["current"]["sequence"] == 2
        fresh_db = root/"fresh-runtime"/"reg"/"reg.sqlite3"
        with readonly(fresh_db) as conn:
            assert conn.execute("SELECT max(number) FROM lfc_schema_migrations").fetchone() == (13,)
        # Independently bootstrap the previous owning schema and add witnesses.
        host, path = root/"host", root/"runtime"
        cache = GitHubBenchCache(root/"cache", Offline(), trusted, HOST)
        outcome, report = initialize_local(cache, first, first_sha, ed_digest, host, path, cert, key)
        assert outcome == "activated" and report["current"]["sequence"] == 1
        db = path/"reg"/"reg.sqlite3"
        rows = seed_reg(db)
        command = [sys.executable, str(ROOT/"scripts/connected_bench_supervisor.py"),
                   "--cache", str(cache.root), "--host-root", str(host),
                   "--trusted-key", str(pub), "--trusted-key-sha256", ed_digest,
                   "--host-platform", HOST, "reg-migration-preview",
                   "--candidate", str(second), "--expected-current-manifest-sha256", first_sha,
                   "--expected-candidate-manifest-sha256", second_sha]
        profile = root/"profile.json"
        profile_data = {"schema_version":1,"profile":"test","host_platform":HOST,"bench_root":str(root),
                        "baseline":str(first),"baseline_manifest_sha256":first_sha,
                        "trusted_key":str(pub),"trusted_key_sha256":ed_digest,
                        "tls_cert":str(cert),"tls_key":str(key),"ci_policy":None,"ci_policy_sha256":None,
                        "migration_evidence_sha256":None,
                        "session":{"bind":"192.0.2.1","clients":["192.0.2.2"],"lifetime":900,
                                   "owner_bind_ipv6":None,"owner_inventory":None,"promotion":None}}
        # RFC1918 fixture addresses only, never bound as a listener.
        profile_data["session"].update(bind="192.168.50.1",clients=["192.168.50.2"])
        profile.write_bytes(encode_canonical(profile_data))
        profile.chmod(0o600)
        wrapper = [sys.executable, str(ROOT/"scripts/operator/benchctl.py"), "--profile", str(profile),
                   *command[command.index("reg-migration-preview"):]]
        protected = [host/"state.json", host/"host-binding.json", path/"runtime-marker.json",
                     path/"backup-key.bin", path/"test-config.json", db,
                     path/"staff"/"staff.sqlite3", path/"website"/"website.sqlite3"]
        unchanged = {p:digest(p.read_bytes()) for p in protected}
        preview_cli = subprocess.run(command, check=True, capture_output=True, text=True, timeout=60)
        result = json.loads(preview_cli.stdout)
        assert result["status"] == "verified-copy-only" and result["migration"] == 13
        assert result["original_store_preserved"] and result["old_rows_preserved"] and result["added_tables_empty"]
        assert not result["candidate_sequence_consumed"] and not result["activation_authorized"] and not result["github_actions_authorized"]
        assert result["current_manifest_sha256"] == first_sha and result["candidate_manifest_sha256"] == second_sha
        wrapped = json.loads(subprocess.run(wrapper, check=True, capture_output=True, text=True, timeout=60).stdout)
        assert wrapped["source_state_sha256"] == result["source_state_sha256"] and wrapped["status"] == "verified-copy-only"
        profile_data["migration_evidence_sha256"] = "0"*64
        profile.write_bytes(encode_canonical(profile_data))
        assert subprocess.run(wrapper, capture_output=True, timeout=60).returncode == 2
        profile_data["migration_evidence_sha256"] = None
        profile.write_bytes(encode_canonical(profile_data))
        assert str(root) not in preview_cli.stdout and rows[0][0] not in preview_cli.stdout and rows[1][0] not in preview_cli.stdout
        assert subprocess.run([*command[:-1], "0"*64], capture_output=True, timeout=60).returncode == 2
        stale = command.copy()
        stale[stale.index("--expected-current-manifest-sha256")+1] = "0"*64
        assert subprocess.run(stale, capture_output=True, timeout=60).returncode == 2
        with _locked(host/"connected-session.lock"):
            assert subprocess.run(command, capture_output=True, timeout=60).returncode == 2
        assert unchanged == {p:digest(p.read_bytes()) for p in protected}
        assert not (host/"generations").exists()
        print("Actual local Reg migration preview: exact signed pins and all-store continuity, stale and busy denial, no staging.")
        policy = encode_canonical(POLICY)
        common = (second, HOST, trusted, ed_digest, policy, digest(policy), second_sha, second_sha, True)
        preview, signed = root/"review", root/"signed"
        evidence = prepare(*common, [{"workflow_id":42,"run_id":200,"attempt":1}], Reader(), preview)
        sign(*common, preview, digest(evidence), ed_key, Reader(), signed)
        cache.source = Source({**second_files, **payload(signed)})
        binding = host_binding(cache, host, runtime=path, baseline=first)
        with watcher_lock(host):
            diagnostic = PersistentDiagnosticRuntime(path, cert, key, first, binding)
            before = diagnostic._state()
            runtime = ConnectedBenchRuntime(diagnostic, trusted, HOST)
            supervisor = BenchSupervisor(cache, policy, Reader(), host, runtime, cert, key)
            try:
                outcome, report = supervisor.tick()
                assert outcome == "rollback-verified", outcome
                assert report["current"]["sequence"] == 1 and report["pending"] is None and not report["blocked"]
                assert diagnostic.continuity(before)
                with supervisor.session_release() as committed:
                    assert digest((committed/"manifest.json").read_bytes()) == first_sha
                    assert runtime.health(committed)
                journal = (host/"state.json").read_bytes()
                assert supervisor.tick()[0] == "replay-denied"
                assert (host/"state.json").read_bytes() == journal and diagnostic.continuity(before)
            finally:
                runtime.stop()
        with readonly(db) as conn:
            assert_rows(conn, rows, 12)
        post_rollback = {p:digest(p.read_bytes()) for p in protected}
        consumed = json.loads(subprocess.run(command, check=True, capture_output=True, text=True, timeout=60).stdout)
        assert consumed["candidate_sequence_consumed"] and not consumed["activation_authorized"]
        assert post_rollback == {p:digest(p.read_bytes()) for p in protected}
        copy_migration(second, db, rows, path/"test-config.json", root/"isolated-reg-copy")
        assert (host/"state.json").read_bytes() == journal
        assert payload(first) == first_files and payload(second) == second_files
        print("Fresh compatible schema13 activated locally; normal watcher refused implicit 12→13 migration, retained healthy previous generation and denied replay. Explicit owning copy-only migration preserved original data.")


if __name__ == "__main__":
    from argparse import ArgumentParser
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("old_recipe", type=Path)
    parser.add_argument("new_recipe", type=Path)
    args = parser.parse_args()
    run(args.old_recipe.resolve(), args.new_recipe.resolve())
