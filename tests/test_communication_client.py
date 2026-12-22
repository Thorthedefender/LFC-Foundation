import unittest
from datetime import datetime, timezone
from email.utils import format_datetime

from lfc_foundation.communication import ApiClient, CommunicationError, HttpTransport, Request, Response, RetryPolicy, TransportError
from lfc_foundation.communication.retry import parse_retry_after
from lfc_foundation.framework import CancellationToken

KEY="550e8400-e29b-41d4-a716-446655440000"
CORR="00000000-0000-4000-8000-000000000001"


class Clock:
    def __init__(self):self.now=0.0
    def __call__(self):return self.now
    def sleep(self,n):self.now+=n


class Sequence:
    def __init__(self,*responses):
        self.responses=list(responses);self.requests=[]
    def send(self,request,timeout):
        self.requests.append((request,timeout))
        value=self.responses.pop(0)
        if isinstance(value,Exception):raise value
        if callable(value):return value(request)
        return value


def ok(corr=CORR):
    return Response(200,{"Content-Type":"application/json","X-Correlation-ID":corr},b'{"ok":true}')


class ClientTests(unittest.TestCase):
    def client(self, transport, clock=None):
        clock=clock or Clock()
        return ApiClient(transport,retry=RetryPolicy(),clock=clock,sleep=clock.sleep,random_value=lambda:0,wall_clock=lambda:0)

    def test_safe_retry_and_correlation(self):
        t=Sequence(TransportError(transient=True),Response(503,{"Retry-After":"1"},b""),ok())
        c=Clock();result=self.client(t,c).request("GET","/test",correlation_id=CORR)
        self.assertEqual(result.value,{"ok":True});self.assertEqual(result.attempts,3)
        self.assertTrue(all(x[0].headers["x-correlation-id"]==CORR for x in t.requests))
        self.assertGreaterEqual(c.now,1)

    def test_unsafe_retry_requires_both_key_and_declaration(self):
        for key in (None,KEY):
            t=Sequence(TransportError(transient=True),ok())
            with self.assertRaises(CommunicationError) as e:self.client(t).request("POST","/test",payload={"x":1},idempotency_key=key)
            self.assertEqual(e.exception.code,"OUTCOME_UNKNOWN");self.assertEqual(len(t.requests),1)
        t=Sequence(TransportError(transient=True),ok())
        with self.assertRaises(CommunicationError) as e:self.client(t).request("POST","/test",provider_idempotent=True)
        self.assertEqual(e.exception.code,"INVALID_IDEMPOTENCY");self.assertEqual(len(t.requests),0)

    def test_idempotent_retry_keeps_same_request(self):
        t=Sequence(TransportError(transient=True),ok())
        result=self.client(t).request("POST","/test",payload={"x":1},provider_idempotent=True,idempotency_key=KEY,correlation_id=CORR)
        self.assertEqual(result.attempts,2)
        self.assertIs(t.requests[0][0],t.requests[1][0])
        self.assertEqual(t.requests[1][0].headers["idempotency-key"],KEY)

    def test_explicit_json_null_distinct_from_no_body(self):
        t=Sequence(ok())
        self.client(t).request('POST','/test',payload=None,correlation_id=CORR)
        self.assertEqual(t.requests[0][0].body,b'null')
        t=Sequence(ok())
        self.client(t).request('POST','/test',correlation_id=CORR)
        self.assertIsNone(t.requests[0][0].body)

    def test_no_retry_auth_or_redirect(self):
        for method,status,code in [("GET",401,"HTTP_ERROR"),("GET",302,"HTTP_ERROR"),("POST",303,"OUTCOME_UNKNOWN")]:
            t=Sequence(Response(status,{},b"synthetic-private"),ok())
            with self.assertRaises(CommunicationError) as e:self.client(t).request(method,"/test",correlation_id=CORR)
            self.assertEqual(e.exception.code,code)
            self.assertEqual(len(t.requests),1);self.assertNotIn("synthetic-private",str(e.exception))

    def test_response_validation(self):
        for response,code in [(ok(KEY),"CORRELATION_MISMATCH"),
            (Response(200,{"Content-Type":"application/json"},b'{"a":1,"a":2}'),"INVALID_RESPONSE"),
            (Response(200,{"content-type":"text/plain"},b"synthetic-private"),"INVALID_RESPONSE"),
            (Response(204,{},b"not empty"),"INVALID_RESPONSE")]:
            with self.subTest(code=code):
                with self.assertRaises(CommunicationError) as e:self.client(Sequence(response)).request("GET","/test",correlation_id=CORR)
                self.assertEqual(e.exception.code,code)
        self.assertIsNone(self.client(Sequence(Response(204,{},b""))).request("GET","/test").value)

    def test_deadline_and_cancellation(self):
        clock=Clock()
        t=Sequence(Response(503,{"Retry-After":"10"},b""),ok())
        with self.assertRaises(CommunicationError) as e:self.client(t,clock).request("GET","/test",timeout=1)
        self.assertEqual(e.exception.code,"DEADLINE_EXCEEDED");self.assertEqual(len(t.requests),1)
        token=CancellationToken();token.cancel()
        t=Sequence(ok())
        with self.assertRaises(CommunicationError) as e:self.client(t).request("GET","/test",cancellation=token)
        self.assertEqual(e.exception.code,"CANCELLED");self.assertEqual(len(t.requests),0)
        def slow(request):clock.now+=2;return ok()
        with self.assertRaises(CommunicationError) as e:self.client(Sequence(slow),clock).request("POST","/test",timeout=1,correlation_id=CORR)
        self.assertEqual(e.exception.code,"OUTCOME_UNKNOWN")

    def test_retry_bound_and_transient_classification(self):
        t=Sequence(*[TransportError(transient=True)]*4)
        with self.assertRaises(CommunicationError) as e:self.client(t).request("GET","/test")
        self.assertEqual(e.exception.attempts,3)
        t=Sequence(TransportError(transient=False),ok())
        with self.assertRaises(CommunicationError):self.client(t).request("GET","/test")
        self.assertEqual(len(t.requests),1)

    def test_headers_paths_and_transport_deny(self):
        for path in ("https://outside.invalid","//evil.invalid","/bad\nheader","/bad\\path","/secret#fragment"):
            with self.assertRaises(CommunicationError):Request("GET",path,{})
        with self.assertRaises(CommunicationError):Request("GET","/test",{"Host":"override"})
        with self.assertRaises(CommunicationError):Request("GET","/test",{"Authorization":"Bearer x\r\nFake: 1"})
        with self.assertRaises(CommunicationError):HttpTransport("http://example.invalid",local_test=True)
        with self.assertRaises(CommunicationError):HttpTransport("http://127.0.0.1")
        with self.assertRaises(CommunicationError):HttpTransport("https://user:pass@example.invalid")
        transport=HttpTransport("http://127.0.0.1:1",local_test=True)
        with self.assertRaises(TransportError):transport.send(Request("GET","/test",{"Authorization":"Bearer SYNTHETIC"}),1)

    def test_retry_after_date(self):
        self.assertEqual(parse_retry_after("4",wall_clock=lambda:0),4)
        date=format_datetime(datetime.fromtimestamp(10,timezone.utc),usegmt=True)
        self.assertEqual(parse_retry_after(date,wall_clock=lambda:4),6)
        self.assertIsNone(parse_retry_after("not a date"))
