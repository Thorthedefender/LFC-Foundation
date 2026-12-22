"""Exercise test-stage/rollback and snapshot/restore on isolated synthetic Linux stores."""
from argparse import ArgumentParser
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic
import json
import os
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from build import ROOT, VERSION
from build_shared import git_bytes
from lfc_foundation.data import LocalStore, StoreConfig
from lfc_foundation.recovery import (BackupContext, RecoveryError, encrypt_snapshot, restore_snapshot,
    schema_digest, stage_candidate, store_health, write_encrypted)
from lfc_foundation.release import ReleaseError
from lfc_foundation.security import SecretValue
from lfc_foundation.values import new_id, format_timestamp

PRIOR_COMMIT = "2bd06d91108f097cf3420015ad7f7df56a7961e6"
PRIOR_VERSION = "0.1.0-dev.16"


def committed(root, expected=None):
    revision = git_bytes(root, "rev-parse", "HEAD").decode().strip()
    if (expected and revision != expected) or git_bytes(root, "status", "--porcelain"):
        raise RuntimeError("Expected clean pinned checkout.")
    return revision


def create_candidate(root, target, keys, keyname):
    subprocess.run([sys.executable, str(root / "scripts/release.py"), "candidate",
                    "--output-dir", str(target), "--test-key-root", str(keys),
                    "--test-key-name", keyname], cwd=target.parent, check=True)


def snapshot_drill(work):
    source = work / "source"
    version = VERSION
    with LocalStore(StoreConfig(source, "LFC-Reg-System", "test")) as store:
        with store.transaction() as db:
            db.execute("CREATE TABLE fixture(id INTEGER PRIMARY KEY, label TEXT NOT NULL)")
            db.execute("INSERT INTO fixture VALUES(1,'SYNTHETIC-CONFIRMED')")
        time = datetime.now(timezone.utc)
        time = time.replace(microsecond=(time.microsecond // 1000) * 1000)
        context = BackupContext(store.config.owner, new_id(), format_timestamp(time), version,
                                schema_digest(store.connection))
        key = SecretValue(os.urandom(32))
        start = monotonic()
        encrypted = encrypt_snapshot(store, context, key)
        path = work / "backup.lfcb"
        write_encrypted(path, encrypted)
        backed_up = monotonic()
        # Later accepted state remains intact; restore never promotes a stale snapshot.
        with store.transaction() as db:
            db.execute("INSERT INTO fixture VALUES(2,'SYNTHETIC-LATER')")
        restore_start = monotonic()
        report = restore_snapshot(path.read_bytes(), context, key, work / "restored")
        with LocalStore(StoreConfig(work / "restored", "LFC-Reg-System", "test")) as restored:
            rows = restored.connection.execute("SELECT id FROM fixture ORDER BY id").fetchall()
            if rows != [(1,)] or not store_health(restored, context.schema_sha256)["ready"]:
                raise RuntimeError("Restored fixture mismatch.")
        if store.connection.execute("SELECT id FROM fixture ORDER BY id").fetchall() != [(1,), (2,)]:
            raise RuntimeError("Original source state changed unexpectedly.")
        return {"snapshot_ready": report["ready"], "promotion": report["promotion"],
                "snapshot_ms": round((backed_up - start) * 1000, 2),
                "restore_ms": round((monotonic() - restore_start) * 1000, 2),
                "later_rows_preserved_in_source": 1, "restored_rows": 1}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--prior-root", type=Path, required=True)
    args = parser.parse_args()
    current = committed(ROOT)
    previous_root = args.prior_root.absolute()
    committed(previous_root, PRIOR_COMMIT)
    with tempfile.TemporaryDirectory(prefix="lfc-recovery-drill-") as directory:
        work = Path(directory)
        keys = work / "keys"; keys.mkdir(mode=0o700)
        key = Ed25519PrivateKey.generate()
        private = keys / "test.key"; private.write_bytes(key.private_bytes_raw()); private.chmod(0o600)
        public = key.public_key().public_bytes_raw()
        current_dir, prior_dir = work / "current-candidate", work / "prior-candidate"
        create_candidate(ROOT, current_dir, keys, private.name)
        create_candidate(previous_root, prior_dir, keys, private.name)
        staged = stage_candidate(current_dir, public, version=VERSION, commit=current, target=work / "current-stage")
        if not staged["ready"]:
            raise RuntimeError("Current test-stage not ready.")
        # Deliberately corrupt only our temporary candidate, then stage last-known-good separately.
        (current_dir / f"lfc-foundation-{VERSION}.pyz").write_bytes(b"SYNTHETIC-CORRUPTION")
        try:
            stage_candidate(current_dir, public, version=VERSION, commit=current, target=work / "failed-stage")
        except (ReleaseError, RecoveryError):
            pass
        else:
            raise RuntimeError("Tampered candidate was allowed.")
        fallback = stage_candidate(prior_dir, public, version=PRIOR_VERSION, commit=PRIOR_COMMIT,
                                   target=work / "rollback-stage")
        if not fallback["ready"] or (work / "failed-stage").exists():
            raise RuntimeError("Rollback or failed-stage isolation failed.")
        print(json.dumps({"profile": "test", "staged": staged, "rollback": fallback,
                          "tampered_stage_rejected": True, "recovery": snapshot_drill(work),
                          "production_deployed": False}, sort_keys=True))


if __name__ == "__main__":
    main()
