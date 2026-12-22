from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import tempfile
from threading import Barrier
import unittest

from lfc_foundation.communication import CommunicationError, IdempotencyScope, SqliteIdempotency
from lfc_foundation.values import new_id

ACTOR="550e8400-e29b-41d4-a716-446655440000"
ORG="00000000-0000-4000-8000-000000000001"
EVENT="00000000-0000-4000-8000-000000000002"
KEY="00000000-0000-4000-8000-000000000003"


def scope(**kwargs):
    return IdempotencyScope(**({"actor_id":ACTOR,"organization_id":ORG,"event_id":EVENT,"operation":"demo.create","key":KEY}|kwargs))


def setup(db):
    db.execute("CREATE TABLE effects(value TEXT)")
    store=SqliteIdempotency(db);store.create_schema()
    return store


def mutate(db):
    db.execute("INSERT INTO effects VALUES ('synthetic')")
    return {"marker":"synthetic"}


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.store=setup(self.db)
    def tearDown(self):self.db.close()
    def count(self):
        return self.db.execute("SELECT count(*) FROM effects").fetchone()[0]

    def test_repeat_conflict(self):
        first=self.store.execute(scope(),{"x":1},mutate)
        repeat=self.store.execute(scope(),{"x":1},mutate)
        self.assertFalse(first.replayed);self.assertTrue(repeat.replayed);self.assertEqual(first.value,repeat.value)
        with self.assertRaises(CommunicationError) as e:self.store.execute(scope(),{"x":2},mutate)
        self.assertEqual(e.exception.code,"IDEMPOTENCY_CONFLICT");self.assertEqual(self.count(),1)

    def test_scope_isolation(self):
        for s in [scope(),scope(actor_id=new_id()),scope(organization_id=new_id()),scope(event_id=new_id()),scope(operation="demo.other")]:
            self.assertFalse(self.store.execute(s,{"x":1},mutate).replayed)
        self.assertEqual(self.count(),5)

    def test_failure_rolls_back_and_retries(self):
        def fail(db):mutate(db);raise RuntimeError("fake private error")
        with self.assertRaises(CommunicationError) as e:self.store.execute(scope(),{"x":1},fail)
        self.assertNotIn("fake private error",str(e.exception));self.assertEqual(self.count(),0)
        self.assertFalse(self.store.execute(scope(),{"x":1},mutate).replayed)
        self.assertEqual(self.count(),1)

    def test_invalid_result_rollback(self):
        def invalid(db):mutate(db);return {"bad":1.2}
        with self.assertRaises(CommunicationError):self.store.execute(scope(),{"x":1},invalid)
        self.assertEqual(self.count(),0)

    def test_wrong_transaction_boundary(self):
        self.db.execute("BEGIN")
        with self.assertRaises(CommunicationError) as e:self.store.execute(scope(),{"x":1},mutate)
        self.assertEqual(e.exception.code,"IDEMPOTENCY_TX");self.db.rollback()
        def invalid(db):mutate(db);db.commit();return {"x":1}
        with self.assertRaises(CommunicationError) as e:self.store.execute(scope(),{"x":1},invalid)
        self.assertEqual(e.exception.code,"OUTCOME_UNKNOWN") # caller violated callback contract
        self.assertEqual(self.count(),1)

    def test_concurrent_duplicate_sqlite(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"local.db"
            db=sqlite3.connect(path);setup(db);db.close()
            barrier=Barrier(2)
            def worker():
                conn=sqlite3.connect(path,timeout=5)
                try:
                    barrier.wait(timeout=3)
                    return SqliteIdempotency(conn).execute(scope(),{"x":1},mutate).replayed
                finally:conn.close()
            with ThreadPoolExecutor(max_workers=2) as pool:
                results=[f.result(timeout=7) for f in [pool.submit(worker),pool.submit(worker)]]
            self.assertEqual(sorted(results),[False,True])
            conn=sqlite3.connect(path)
            try:self.assertEqual(conn.execute("SELECT count(*) FROM effects").fetchone()[0],1)
            finally:conn.close()
