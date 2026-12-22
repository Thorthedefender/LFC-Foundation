"""Authenticated test-store snapshots: no production data, overwrite or promotion."""
from __future__ import annotations

from dataclasses import dataclass, asdict
from pathlib import Path
import os
import re
import sqlite3
import stat
from time import monotonic
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from ..data import LocalStore, StoreConfig
from ..security import SecretValue
from ..values import encode_canonical, parse_id, parse_timestamp
from .health import RecoveryError, verify_connection, store_health

_MAGIC = b"LFCB1"
_MAX = 16 * 1024 * 1024
_OWNERS = {"LFC-Staff-System", "LFC-Reg-System", "LFC-Website"}


@dataclass(frozen=True)
class BackupContext:
    owner: str
    snapshot_id: str
    created_at: str
    version: str
    schema_sha256: str
    profile: str = "test"

    def __post_init__(self):
        if self.owner not in _OWNERS or self.profile != "test":
            raise RecoveryError("Backup requires an owning test store.")
        parse_id(self.snapshot_id)
        parse_timestamp(self.created_at)
        if (type(self.version) is not str or not re.fullmatch(r"0\.1\.0-dev\.[0-9]{1,6}", self.version) or
                type(self.schema_sha256) is not str or not re.fullmatch(r"[a-f0-9]{64}", self.schema_sha256)):
            raise RecoveryError("Invalid backup context.")

    def aad(self):
        return _MAGIC + encode_canonical(asdict(self))


def _cipher(key: SecretValue) -> AESGCM:
    if type(key) is not SecretValue or len(key.reveal_bytes()) != 32:
        raise RecoveryError("Explicit 32-byte snapshot key required.")
    return AESGCM(key.reveal_bytes())


def _copy(source, target):
    deadline = monotonic() + 10
    page_size = source.execute("PRAGMA page_size").fetchone()[0]
    def progress(_status, _remaining, _total):
        if monotonic() > deadline:
            raise RecoveryError("Snapshot copy deadline exceeded.")
        if _total * page_size > _MAX:
            raise RecoveryError("Snapshot exceeds test limit.")
    source.backup(target, pages=128, progress=progress, sleep=0.05)


def encrypt_snapshot(store: LocalStore, context: BackupContext, key: SecretValue) -> bytes:
    if (type(context) is not BackupContext or type(store) is not LocalStore or store.config.owner != context.owner or
            not store_health(store, context.schema_sha256)["ready"]):
        raise RecoveryError("Source test store not ready for snapshot.")
    cipher = _cipher(key)
    memory = sqlite3.connect(":memory:")
    try:
        _copy(store.connection, memory)
        verify_connection(memory, context.owner, context.schema_sha256)
        raw = memory.serialize()
        if not 0 < len(raw) <= _MAX:
            raise RecoveryError("Snapshot exceeds test limit.")
        nonce = os.urandom(12)
        return _MAGIC + nonce + cipher.encrypt(nonce, raw, context.aad())
    except sqlite3.Error as exc:
        raise RecoveryError("Snapshot creation failed.") from exc
    finally:
        memory.close()


def _safe_parent(parent: Path):
    if os.name != "posix" or not isinstance(parent, Path) or not parent.is_absolute():
        raise RecoveryError("Protected POSIX scratch parent required.")
    try:
        info = parent.lstat()
    except OSError as exc:
        raise RecoveryError("Scratch parent unavailable.") from exc
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise RecoveryError("Scratch parent must be owner-only and regular.")


def write_encrypted(path: Path, payload: bytes):
    _safe_parent(path.parent)
    if type(payload) is not bytes or not payload.startswith(_MAGIC) or len(payload) > _MAX + 33:
        raise RecoveryError("Invalid encrypted snapshot.")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError as exc:
        raise RecoveryError("Cannot write new encrypted snapshot.") from exc


def restore_snapshot(payload: bytes, context: BackupContext, key: SecretValue, target: Path) -> dict:
    if (type(context) is not BackupContext or type(payload) is not bytes or not payload.startswith(_MAGIC)
            or not 33 < len(payload) <= _MAX + 33):
        raise RecoveryError("Invalid encrypted snapshot.")
    _safe_parent(target.parent)
    if target.exists() or target.is_symlink():
        raise RecoveryError("Restore target must not exist.")
    memory = sqlite3.connect(":memory:")
    try:
        try:
            raw = _cipher(key).decrypt(payload[5:17], payload[17:], context.aad())
        except InvalidTag as exc:
            raise RecoveryError("Snapshot authentication failed.") from exc
        if not 0 < len(raw) <= _MAX:
            raise RecoveryError("Snapshot size invalid.")
        memory.deserialize(raw)
        memory.execute("PRAGMA trusted_schema=OFF")
        verify_connection(memory, context.owner, context.schema_sha256)
        target.mkdir(mode=0o700, parents=False, exist_ok=False)
        with LocalStore(StoreConfig(target, context.owner, "test")) as restored:
            _copy(memory, restored.connection)
            report = store_health(restored, context.schema_sha256)
            if not report["ready"]:
                raise RecoveryError("Restored store failed readiness.")
        return {"ready": True, "snapshot_id": context.snapshot_id, "owner": context.owner,
                "schema_sha256": context.schema_sha256, "promotion": False}
    except (sqlite3.Error, OSError) as exc:
        raise RecoveryError("Isolated restore failed.") from exc
    finally:
        memory.close()
