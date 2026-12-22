import io
import json
import unittest
from datetime import datetime,timezone

from lfc_foundation.diagnostic import DiagnosticConfig,DiagnosticLogger,JsonLineSink,MemorySink,Metrics,problem_for
from lfc_foundation.framework import FrameworkError
from lfc_foundation.identity import IdentityError
from lfc_foundation.communication import CommunicationError
from lfc_foundation.security import SecretValue
from lfc_foundation.values import parse_id

CORR="550e8400-e29b-41d4-a716-446655440000"
OP="fixture.create"


class DiagnosticTests(unittest.TestCase):
    def logger(self,sink=None,debug=False):
        return DiagnosticLogger(DiagnosticConfig("LFC-Foundation","0.1.0-dev.10","test",(OP,),debug),
                                sink if sink is not None else MemorySink(),
                                clock=lambda:datetime(2026,12,22,7,20,tzinfo=timezone.utc))

    def fields(self):
        return {"event":"operation.rejected","severity":"WARN","correlation_id":CORR,
                "operation":OP,"code":"ACCESS_DENIED","outcome":"denied","duration_ms":3}

    def test_problem_safe_mapping_and_privacy(self):
        p=problem_for(IdentityError("TOKEN_INACTIVE","SYNTHETIC-PRIVATE"),correlation_id=CORR).as_dict()
        self.assertEqual(p["status"],401);self.assertEqual(p["code"],"AUTHENTICATION_REQUIRED")
        self.assertEqual(p["correlation_id"],CORR)
        self.assertNotIn("SYNTHETIC-PRIVATE",json.dumps(p))
        h=problem_for(FrameworkError("ACCESS_DENIED","secret"),hide_denied=True).as_dict()
        self.assertEqual(h["status"],404);parse_id(h["correlation_id"])
        u=problem_for(CommunicationError("OUTCOME_UNKNOWN","synthetic"),correlation_id=CORR)
        self.assertEqual(u.code,"OUTCOME_UNKNOWN");self.assertFalse(u.retry_hint)

    def test_unknown_exception_not_inspected(self):
        class Hostile(RuntimeError):
            def __str__(self):raise AssertionError("Should not stringify.")
        p=problem_for(Hostile("secret"),correlation_id="malformed")
        self.assertEqual(p.code,"INTERNAL_ERROR");parse_id(p.correlation_id)
        p=problem_for(FrameworkError("SYNTHETIC-TOKEN","SYNTHETIC-SECRET"))
        self.assertEqual(p.code,"INTERNAL_ERROR")

    def test_allowlist_and_no_value_traversal(self):
        sink=MemorySink();log=self.logger(sink)
        fields=self.fields()|{"email":"fake@example.invalid","authorization":"Bearer FAKE","secret":SecretValue(b"FIXTURE_SECRET"),
                             "request":{"card":"FAKE-CARD"},"exception":RuntimeError("FAKE-TRACE")}
        self.assertTrue(log.emit(fields).accepted)
        lines,lost=sink.snapshot()
        self.assertEqual(lost,0);self.assertEqual(len(lines),1)
        doc=json.loads(lines[0]);self.assertEqual(doc["timestamp"],"2026-12-22T07:20:00.000Z")
        self.assertEqual(doc["code"],"ACCESS_DENIED")
        for value in (b"fake@example",b"Bearer",b"FIXTURE_SECRET",b"FAKE-CARD",b"FAKE-TRACE"):
            self.assertNotIn(value,lines[0])

    def test_bad_allowed_values_reject(self):
        sink=MemorySink();log=self.logger(sink)
        for patch in [{"event":"unknown"},{"severity":"WARN\nINJECT"},{"correlation_id":"SYNTHETIC_SECRET"},
                      {"code":"SYNTHETIC-PRIVATE"},{"operation":"unknown-user-identifier"},{"duration_ms":True},
                      {"duration_ms":-1},{"outcome":"secret"},{"health":{"raw":"synthetic"}}]:
            with self.subTest(patch=patch):self.assertFalse(log.emit(self.fields()|patch).accepted)
        self.assertEqual(sink.snapshot(),((),0))

    def test_bounded_sink_and_debug(self):
        sink=MemorySink(2);logger=self.logger(sink)
        self.assertEqual(logger.emit(self.fields()|{"severity":"DEBUG"}).code,"DEBUG_DISABLED")
        for n in range(3):self.assertTrue(logger.emit(self.fields()|{"duration_ms":n}).accepted)
        data,lost=sink.snapshot();self.assertEqual(len(data),2);self.assertEqual(lost,1)
        self.assertEqual(json.loads(data[-1])["duration_ms"],2)
        self.assertTrue(self.logger(debug=True).emit(self.fields()|{"severity":"DEBUG"}).accepted)
        with self.assertRaises(ValueError):DiagnosticConfig("LFC-Foundation","0.1.0","production",(OP,),True)

    def test_json_line_and_unavailable_sink(self):
        output=io.BytesIO();log=self.logger(JsonLineSink(output));log.emit(self.fields())
        self.assertEqual(output.getvalue().count(b"\n"),1)
        with self.assertRaises(ValueError):JsonLineSink(output).write(b"{}\n{}\n")
        class Broken:
            def write(self,line):raise RuntimeError("synthetic private detail")
        r=self.logger(Broken()).emit(self.fields())
        self.assertEqual(r.code,"SINK_UNAVAILABLE")
        self.assertFalse(r.accepted)

    def test_bounded_low_cardinality_metrics(self):
        metrics=Metrics((OP,))
        self.assertTrue(metrics.observe(OP,"success",4))
        self.assertTrue(metrics.observe(OP,"success",12))
        self.assertTrue(metrics.observe(OP,"denied",1))
        for x in ("private-actor-id","arbitrary-event"):
            self.assertFalse(metrics.observe(x,"success",1))
        self.assertFalse(metrics.observe(OP,"secret",1))
        self.assertFalse(metrics.observe(OP,"success",True))
        records=metrics.snapshot()
        hit=next(r for r in records if r["outcome"]=="success")
        self.assertEqual((hit["count"],hit["total_ms"],hit["max_ms"]),(2,16,12))
