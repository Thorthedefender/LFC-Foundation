from dataclasses import replace
import sqlite3
import unittest

from lfc_foundation.diagnostic import AuditRecord,SqliteAudit
from lfc_foundation.diagnostic.audit import AuditError
from lfc_foundation.values import new_id,decode_canonical

ACTOR="550e8400-e29b-41d4-a716-446655440000"
ORG="00000000-0000-4000-8000-000000000001"
EVENT="00000000-0000-4000-8000-000000000002"
RID="00000000-0000-4000-8000-000000000003"
CORR="00000000-0000-4000-8000-000000000004"

def record():
    return AuditRecord(new_id(),"LFC-Reg-System","reg.badge.checkin",ACTOR,ORG,EVENT,RID,CORR,
                       "2026-12-22T07:20:00.000Z","committed","DOMAIN_COMMITTED")

class AuditTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.audit=SqliteAudit(self.db,"LFC-Reg-System")
        self.audit.create_schema()
        self.db.execute("CREATE TABLE domain(value TEXT)")
    def tearDown(self):self.db.close()
    def count(self,table):
        return self.db.execute("SELECT count(*) FROM "+table).fetchone()[0]
    def test_atomic_append_with_domain(self):
        r=record()
        with self.db:
            self.db.execute("INSERT INTO domain VALUES ('synthetic')")
            self.audit.append(r)
        result=decode_canonical(self.db.execute("SELECT payload FROM lfc_audit_v1").fetchone()[0])
        self.assertEqual(result,r.payload())
        self.assertNotIn(ACTOR,repr(r))
        self.assertEqual(self.count("domain"),1)
    def test_rollback_and_duplicate(self):
        r=record()
        with self.assertRaises(RuntimeError):
            with self.db:
                self.db.execute("INSERT INTO domain VALUES ('synthetic')")
                self.audit.append(r)
                raise RuntimeError("synthetic failure")
        self.assertEqual(self.count("domain"),0);self.assertEqual(self.count("lfc_audit_v1"),0)
        with self.db:
            self.db.execute("INSERT INTO domain VALUES ('synthetic')");self.audit.append(r)
        with self.assertRaises(AuditError):
            with self.db:
                self.db.execute("INSERT INTO domain VALUES ('another')");self.audit.append(r)
        self.assertEqual(self.count("domain"),1);self.assertEqual(self.count("lfc_audit_v1"),1)
    def test_require_transaction_and_provider(self):
        with self.assertRaises(AuditError):self.audit.append(record())
        with self.db:
            self.db.execute("INSERT INTO domain VALUES ('synthetic')")
            with self.assertRaises(AuditError):SqliteAudit(self.db,"LFC-Staff-System").append(record())
        with self.assertRaises(ValueError):replace(record(),provider="LFC-Staff-System")
    def test_sensitive_commit_and_reason_required(self):
        with self.assertRaises(ValueError):replace(record(),action="reg.refund.execute")
        with self.assertRaises(ValueError):replace(record(),reason="EXPLICIT_DENY")
        ok=replace(record(),action="reg.refund.execute",approval_id=new_id())
        self.assertIsNotNone(ok.approval_id)
