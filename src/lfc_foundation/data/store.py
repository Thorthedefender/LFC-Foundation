"""Separate owner-specific SQLite development stores, not production DB selection."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import os
import sqlite3
import stat

from .errors import DataError

_FILES={"LFC-Staff-System":"staff.sqlite3","LFC-Reg-System":"reg.sqlite3","LFC-Website":"website.sqlite3"}


@dataclass(frozen=True)
class StoreConfig:
    root:Path
    owner:str
    profile:str="local"
    busy_ms:int=1000

    def __post_init__(self):
        if (not isinstance(self.root,Path) or not self.root.is_absolute()
            or type(self.owner) is not str or self.owner not in _FILES
            or self.profile not in ("local","test")
            or type(self.busy_ms) is not int or not 1<=self.busy_ms<=10000):
            raise DataError("STORE_CONFIG","Authorized owner, absolute local root and local/test profile required.")


def _protected_dir(path):
    try:
        path.mkdir(mode=0o700,parents=True,exist_ok=True)
        s=path.lstat()
    except OSError as exc:
        raise DataError("STORE_PATH","Could not create or inspect local store root.") from exc
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode & 0o077:
        raise DataError("STORE_PERMISSIONS","Use an owner-only regular directory, not a symlink.")


def _safe_database_file(path):
    try:
        # Create with restrictive permissions before SQLite opens it.
        try:
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            os.close(fd)
        except FileExistsError:
            pass
        s=path.lstat()
    except OSError as exc:
        raise DataError("STORE_PATH","Could not initialize local database file.") from exc
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode & 0o077:
        raise DataError("STORE_PERMISSIONS","Use an owner-only regular database file.")


def _authorizer(op,p1,p2,_db,_trigger):
    # Local architectural defense. Owning trusted code still needs least-privilege process isolation.
    if op in (sqlite3.SQLITE_ATTACH,sqlite3.SQLITE_DETACH):
        return sqlite3.SQLITE_DENY
    if op==sqlite3.SQLITE_FUNCTION and (p2 or "").lower()=="load_extension":
        return sqlite3.SQLITE_DENY
    if op==sqlite3.SQLITE_PRAGMA and (p1 or "").lower() in {"foreign_keys","writable_schema","journal_mode","trusted_schema"} and p2 is not None:
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


class LocalStore:
    """Trusted caller owns its connection; no direct cross-domain access API."""

    def __init__(self,config:StoreConfig):
        if type(config) is not StoreConfig:
            raise DataError("STORE_CONFIG","Valid local store config required.")
        if os.name!="posix" or not hasattr(os,"O_NOFOLLOW"):
            raise DataError("STORE_PLATFORM","Owner-only local store permissions adapter unavailable.")
        self.config=config
        self.path=config.root/_FILES[config.owner]
        _protected_dir(config.root)
        _safe_database_file(self.path)
        self._conn=None
        try:
            self._conn=sqlite3.connect(self.path,timeout=config.busy_ms/1000,isolation_level=None)
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute("PRAGMA trusted_schema=OFF")
            if self._conn.execute("PRAGMA foreign_keys").fetchone()[0]!=1:
                raise DataError("STORE_CONFIG","Foreign keys must be enabled.")
            self._conn.set_authorizer(_authorizer)
            with self.transaction() as conn:
                conn.execute("CREATE TABLE IF NOT EXISTS lfc_store_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1), owner TEXT NOT NULL, profile TEXT NOT NULL)")
                row=conn.execute("SELECT owner,profile FROM lfc_store_identity WHERE singleton=1").fetchone()
                if row is None:
                    # Refuse to claim an arbitrary pre-existing DB with domain tables.
                    others=conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT IN ('lfc_store_identity','sqlite_sequence')").fetchall()
                    if others:
                        raise DataError("STORE_OWNER","Unidentified database cannot be adopted.")
                    conn.execute("INSERT INTO lfc_store_identity VALUES(1,?,?)",(config.owner,config.profile))
                elif row!=(config.owner,config.profile):
                    raise DataError("STORE_OWNER","Database identity does not match configured owner/profile.")
        except (sqlite3.Error,DataError) as exc:
            self.close()
            if isinstance(exc,DataError):raise
            raise DataError("STORE_UNAVAILABLE","Could not open the owning database.") from exc

    @property
    def connection(self):
        if self._conn is None:raise DataError("STORE_CLOSED","Owning store not open.")
        return self._conn

    @contextmanager
    def transaction(self):
        conn=self.connection
        if conn.in_transaction:raise DataError("TRANSACTION_NESTED","Nested owning transaction not supported.")
        try:
            conn.execute("BEGIN IMMEDIATE")
        except sqlite3.Error as exc:
            raise DataError("STORE_UNAVAILABLE","Could not begin owning transaction.") from exc
        try:
            yield conn
            if not conn.in_transaction:
                raise DataError("OUTCOME_UNKNOWN","Callback ended transaction; reconcile owning store.")
            conn.commit()
        except BaseException as exc:
            if not conn.in_transaction:
                if isinstance(exc,DataError) and exc.code=='OUTCOME_UNKNOWN':raise
                raise DataError('OUTCOME_UNKNOWN','Transaction ended unexpectedly; reconcile owning authority.') from exc
            if conn.in_transaction:
                try:conn.rollback()
                except sqlite3.Error as rollback:
                    raise DataError("OUTCOME_UNKNOWN","Owning transaction rollback failed.") from rollback
            if isinstance(exc,DataError) or not isinstance(exc,Exception):raise
            # Failure is redacted; do not expose constraints/SQL/parameters.
            raise DataError("TRANSACTION_FAILED","Owning transaction failed; verify state.") from exc

    def close(self):
        if self._conn is not None:
            conn=self._conn;self._conn=None
            try:
                if conn.in_transaction:conn.rollback()
            finally:conn.close()

    def __enter__(self):return self
    def __exit__(self,*_ignored):self.close()
