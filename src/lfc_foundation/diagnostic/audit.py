"""Distinct provider-owned audit record/transaction adapter; not general logging."""
from dataclasses import dataclass,field
import sqlite3
from ..permissions.vocabulary import VOCABULARY,POLICY_VERSION
from ..values import parse_id,parse_timestamp,encode_canonical,ValueContractError

_OUTCOMES={"allowed","denied","committed","failed","pending"}
_REASONS={"AUTHORIZED","PUBLIC_PROJECTION","ACTION_UNKNOWN","RESOURCE_AUTHORITY",
          "SCOPE_MISMATCH","NOT_PUBLISHED","PRINCIPAL_DENIED","POLICY_UNAVAILABLE",
          "EXPLICIT_DENY","OWNER_MISMATCH","NO_SCOPED_GRANT","DELEGATION_DENIED",
          "APPROVAL_REQUIRED","APPROVAL_CONSUMPTION_REQUIRED","DOMAIN_COMMITTED",
          "DOMAIN_CONFLICT","DEPENDENCY_UNAVAILABLE","OUTCOME_UNKNOWN"}


@dataclass(frozen=True)
class AuditRecord:
    id:str=field(repr=False)
    provider:str
    action:str
    actor_id:str=field(repr=False)
    organization_id:str=field(repr=False)
    event_id:str=field(repr=False)
    resource_id:str=field(repr=False)
    correlation_id:str=field(repr=False)
    timestamp:str
    outcome:str
    reason:str
    policy_version:str=POLICY_VERSION
    approval_id:str|None=field(default=None,repr=False)

    def __post_init__(self):
        for item in (self.id,self.actor_id,self.organization_id,self.event_id,self.resource_id,self.correlation_id):
            parse_id(item)
        if self.approval_id is not None:parse_id(self.approval_id)
        parse_timestamp(self.timestamp)
        if (type(self.action) is not str or self.action not in VOCABULARY
            or self.provider!=VOCABULARY[self.action].provider
            or type(self.outcome) is not str or self.outcome not in _OUTCOMES
            or type(self.reason) is not str or self.reason not in _REASONS or self.policy_version!=POLICY_VERSION):
            raise ValueError("Invalid provider audit record.")
        if self.outcome=="committed" and VOCABULARY[self.action].approval_required and self.approval_id is None:
            raise ValueError("Sensitive committed action requires consumed approval reference.")
        if self.outcome=="committed" and self.reason!="DOMAIN_COMMITTED":
            raise ValueError("Committed outcome requires domain completion reason.")
        if self.outcome=="allowed" and self.reason not in ("AUTHORIZED","PUBLIC_PROJECTION"):
            raise ValueError("Allowed outcome requires matching decision reason.")

    def payload(self):
        return {k:getattr(self,k) for k in ("id","provider","action","actor_id","organization_id","event_id",
            "resource_id","correlation_id","timestamp","outcome","reason","policy_version","approval_id")}


class AuditError(RuntimeError):pass


class SqliteAudit:
    """Caller-owned service DB only. Append inside existing authoritative transaction.
    Provider controls query access and retention; this helper has no export/read API.
    """
    def __init__(self,connection:sqlite3.Connection,provider:str):
        if provider not in ("LFC-Staff-System","LFC-Reg-System","LFC-Website"):
            raise AuditError("Invalid owning provider.")
        self._connection=connection
        self._provider=provider

    def create_schema(self):
        if self._connection.in_transaction:raise AuditError("Audit schema setup needs separate transaction.")
        try:
            self._connection.execute("CREATE TABLE IF NOT EXISTS lfc_audit_v1(id TEXT PRIMARY KEY, provider TEXT NOT NULL, payload BLOB NOT NULL)")
        except sqlite3.Error as exc:raise AuditError("Audit schema setup failed.") from exc

    def append(self,record:AuditRecord):
        if not self._connection.in_transaction:
            raise AuditError("Audit must be part of an owning transaction.")
        if type(record) is not AuditRecord or record.provider!=self._provider:
            raise AuditError("Invalid audit record for owning provider.")
        try:
            self._connection.execute("INSERT INTO lfc_audit_v1(id,provider,payload) VALUES(?,?,?)",
                (record.id,record.provider,encode_canonical(record.payload())))
        except (sqlite3.Error,ValueContractError) as exc:
            raise AuditError("Required audit append failed; abort owning transaction.") from exc
