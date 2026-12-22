"""Owning-service SQLite development adapter: mutation and key/result atomic."""
from dataclasses import dataclass, field
from hashlib import sha256
import re
import sqlite3

from ..values import ValueContractError, parse_id, encode_canonical, decode_canonical
from .errors import CommunicationError

_ACTION=re.compile(r"[a-z][a-z0-9_.-]{0,79}")


@dataclass(frozen=True)
class IdempotencyScope:
    actor_id:str=field(repr=False)
    organization_id:str=field(repr=False)
    event_id:str=field(repr=False)
    operation:str
    key:str=field(repr=False)

    def __post_init__(self):
        try:
            for v in (self.actor_id,self.organization_id,self.event_id,self.key):
                parse_id(v)
        except ValueContractError as exc:
            raise CommunicationError("IDEMPOTENCY_SCOPE","Invalid canonical idempotency scope.") from exc
        if type(self.operation) is not str or _ACTION.fullmatch(self.operation) is None:
            raise CommunicationError("IDEMPOTENCY_SCOPE","Invalid operation identifier.")


@dataclass(frozen=True)
class IdempotencyResult:
    value:object=field(repr=False)
    replayed:bool


class SqliteIdempotency:
    """Use caller-owned service DB, after verified auth/policy.
    Callback must perform only SQLite changes on this connection and not control
    transactions, execute external effects, or call nested idempotency execution.
    """

    def __init__(self,connection:sqlite3.Connection):
        self.connection=connection

    def create_schema(self):
        if self.connection.in_transaction:
            raise CommunicationError("IDEMPOTENCY_TX","Schema initialization needs a separate transaction.")
        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS lfc_idempotency_v1 (
              actor_id TEXT NOT NULL, organization_id TEXT NOT NULL, event_id TEXT NOT NULL, operation TEXT NOT NULL, key TEXT NOT NULL,
              fingerprint TEXT NOT NULL, result BLOB NOT NULL,
              PRIMARY KEY(actor_id,organization_id,event_id,operation,key)
            )
        """)

    def execute(self,scope:IdempotencyScope,payload,mutation):
        if type(scope) is not IdempotencyScope or not callable(mutation):
            raise CommunicationError("IDEMPOTENCY_SCOPE","Valid scope and owning-store callback required.")
        if self.connection.in_transaction:
            raise CommunicationError("IDEMPOTENCY_TX","Nested transaction is not supported.")
        try:
            fingerprint=sha256(encode_canonical(payload)).hexdigest()
        except ValueContractError as exc:
            raise CommunicationError("IDEMPOTENCY_PAYLOAD","Payload outside canonical value profile.") from exc
        keys=(scope.actor_id,scope.organization_id,scope.event_id,scope.operation,scope.key)
        try:
            self.connection.execute("BEGIN IMMEDIATE")
        except sqlite3.Error as exc:
            raise CommunicationError("IDEMPOTENCY_UNAVAILABLE","Owning store is busy or unavailable.") from exc
        try:
            row=self.connection.execute(
                "SELECT fingerprint,result FROM lfc_idempotency_v1 WHERE actor_id=? AND organization_id=? AND event_id=? AND operation=? AND key=?",keys).fetchone()
            if row:
                if row[0]!=fingerprint:
                    raise CommunicationError("IDEMPOTENCY_CONFLICT","Operation key bound to a different request.")
                result=decode_canonical(row[1])
                self.connection.commit()
                return IdempotencyResult(result,True)
            result=mutation(self.connection)
            if not self.connection.in_transaction:
                raise CommunicationError("OUTCOME_UNKNOWN","Callback broke transaction boundary; reconcile.")
            encoded=encode_canonical(result)
            self.connection.execute(
                "INSERT INTO lfc_idempotency_v1(actor_id,organization_id,event_id,operation,key,fingerprint,result) VALUES(?,?,?,?,?,?,?)",
                (*keys,fingerprint,encoded))
            self.connection.commit()
            return IdempotencyResult(decode_canonical(encoded),False)
        except Exception as exc:
            if self.connection.in_transaction:
                try:
                    self.connection.rollback()
                except sqlite3.Error as rollback:
                    raise CommunicationError('OUTCOME_UNKNOWN','Owning-store rollback failed; reconcile.') from rollback
            if isinstance(exc,CommunicationError):
                raise
            raise CommunicationError("IDEMPOTENCY_FAILED","Owning-store operation failed; verify authoritative state.") from exc
