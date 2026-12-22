"""Leak-safe owning SQLite test-store readiness and schema fingerprint."""
from hashlib import sha256
import sqlite3
from ..data import LocalStore
from ..values import encode_canonical


class RecoveryError(ValueError):
    """Safe local test recovery error."""


def schema_digest(connection: sqlite3.Connection) -> str:
    rows = connection.execute("SELECT type,name,tbl_name,sql FROM sqlite_schema "
                              "WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name").fetchall()
    return sha256(encode_canonical([list(row) for row in rows])).hexdigest()


def verify_connection(connection: sqlite3.Connection, owner: str, expected_schema: str) -> None:
    if connection.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise RecoveryError("Database integrity check failed.")
    if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise RecoveryError("Database foreign-key check failed.")
    marker = connection.execute("SELECT owner,profile FROM lfc_store_identity WHERE singleton=1").fetchone()
    if marker != (owner, "test") or schema_digest(connection) != expected_schema:
        raise RecoveryError("Database ownership or schema mismatch.")


def store_health(store: LocalStore, expected_schema: str) -> dict:
    if type(store) is not LocalStore or store.config.profile != "test":
        return {"ready": False, "code": "TEST_PROFILE_REQUIRED"}
    try:
        if store.connection.in_transaction:
            return {"ready": False, "code": "TRANSACTION_ACTIVE"}
        verify_connection(store.connection, store.config.owner, expected_schema)
        return {"ready": True, "code": "READY", "schema_sha256": expected_schema}
    except (ValueError, RuntimeError, sqlite3.Error):
        return {"ready": False, "code": "STORE_NOT_READY"}
