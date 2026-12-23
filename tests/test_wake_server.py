"""Actual isolated TLS: dedicated host wake lane, exact scoped request only."""
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest import TestCase
from http.client import HTTPSConnection
from subprocess import run
import sys

from lfc_foundation.security import SecretValue, TlsClientPolicy, TlsServerPolicy
from lfc_foundation.values import decode_canonical, encode_canonical, new_id
from lfc_foundation.ecosystem.wake_server import (TestWakeControl, TestWakeServer,
    validate_receipt, validate_review)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from bench_update.wake_mailbox import WakeMailbox


class LocalFixture(TestWakeControl):
    def __init__(self, root):
        self.manifest = "a" * 64
        self.release = new_id()
        self.mailbox = WakeMailbox(root, clock=lambda: 1800000000)
        self.calls = []

    def review(self):
        return {"manifest_sha256": self.manifest, "sequence": 1, "release_id": self.release}

    def queue(self, request_id, expected_manifest_sha256):
        self.calls.append((request_id, expected_manifest_sha256))
        if expected_manifest_sha256 != self.manifest:
            raise ValueError("Stale exact review.")
        return self.mailbox.queue(request_id, expected_manifest_sha256)


class WakeServerTests(TestCase):
    def test_exact_response_schema_rejects_paths_unknown_result_and_bad_claim(self):
        base = {"manifest_sha256": "a" * 64, "sequence": 1, "release_id": new_id()}
        self.assertEqual(validate_review(base), base)
        for review in ({**base, "path": "/not-exported"}, {**base, "sequence": True},
                       {**base, "sequence": 2147483648}, {**base, "release_id": "incorrect"}):
            with self.assertRaises(ValueError):
                validate_review(review)
        receipt = {"request_id": new_id(), "manifest_sha256": "a" * 64,
                   "queued_at": 1000, "expires_at": 2800, "claimed_at": None,
                   "status": "queued", "result": None}
        self.assertEqual(validate_receipt(receipt, receipt["request_id"], "a" * 64), receipt)
        for malformed in ({**receipt, "path": "/not-exported"}, {**receipt, "claimed_at": 1000},
                          {**receipt, "expires_at": 2801}, {**receipt, "status": []},
                          {**receipt, "status": "processed", "claimed_at": 1001, "result": "private-data"},
                          {**receipt, "status": "processing", "claimed_at": 2800}):
            with self.assertRaises(ValueError):
                validate_receipt(malformed, receipt["request_id"], "a" * 64)

    def test_tls_dedicated_proof_exact_route_body_and_replay(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            cert, key = root / "ca.pem", root / "key.pem"
            run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-sha256", "-keyout", str(key), "-out", str(cert), "-days", "1",
                 "-subj", "/CN=synthetic-wake", "-addext", "subjectAltName=IP:127.0.0.1",
                 "-addext", "basicConstraints=critical,CA:TRUE"],
                capture_output=True, check=True, timeout=20)
            key.chmod(0o600)
            org, event = new_id(), new_id()
            control = LocalFixture(root)
            proof = SecretValue(b"w" * 48)
            tls = TlsServerPolicy(cert, key)
            context = TlsClientPolicy(ca_file=cert).context()
            with self.assertRaises(ValueError):
                TestWakeServer(control, proof, tls, org, event, profile="production")
            with TestWakeServer(control, proof, tls, org, event, profile="test", clock=lambda: 1800000000) as server:
                self.assertEqual(server.server_address[0], "127.0.0.1")
                thread = Thread(target=server.serve_forever, daemon=True)
                thread.start()
                auth = {"Authorization": "Bearer " + "w" * 48}
                json_headers = {**auth, "Content-Type": "application/json"}

                def request(method, path, body=None, headers=None):
                    conn = HTTPSConnection("127.0.0.1", server.server_port, context=context, timeout=5)
                    try:
                        conn.request(method, path, body=body, headers=headers or {})
                        response = conn.getresponse()
                        return response.status, decode_canonical(response.read())
                    finally:
                        conn.close()

                try:
                    review, queue = server.route + "/review", server.route + "/queue"
                    for method, path, headers in (
                        ("GET", review, {}),
                        ("GET", review, {"Authorization": "Bearer " + "s" * 48}),
                        ("GET", review.replace(event, new_id()), auth),
                        ("GET", review + "?arbitrary=1", auth),
                        ("GET", review, {**auth, "Cookie": "not-allowed=1"}),
                        ("GET", review, {**auth, "Host": "wrong.invalid"}),
                        ("GET", "/" + review, auth),
                        ("GET", review, {**auth, "Origin": "https://wrong.invalid"}),
                        ("GET", review, {**auth, "Forwarded": "for=127.0.0.1"}),
                        ("GET", review, {**auth, "X-Forwarded-Host": "wrong.invalid"}),
                        ("GET", review, {**auth, "Expect": "100-continue"}),
                        ("GET", review, {**auth, "Proxy-Authorization": "Bearer unrelated"}),
                        ("GET", queue, auth),
                        ("POST", review, json_headers),
                    ):
                        self.assertEqual(request(method, path, headers=headers)[0], 403)

                    status, envelope = request("GET", review, headers=auth)
                    self.assertEqual(status, 200)
                    self.assertEqual(envelope, {
                        "contract_version": "1.0.0", "profile": "test",
                        "org_id": org, "event_id": event, "sampled_at_epoch": 1800000000,
                        "operation": "review", "value": control.review(),
                    })
                    request_id = new_id()
                    body = {"request_id": request_id, "expected_manifest_sha256": control.manifest}
                    for raw in (b"{}", b'{"request_id":"bad","request_id":"other"}',
                                encode_canonical({**body, "candidate": "arbitrary"}),
                                encode_canonical({**body, "expected_manifest_sha256": "BAD"}),
                                b"x" * 513):
                        self.assertEqual(request("POST", queue, raw, json_headers)[0], 400)
                    self.assertEqual(request("POST", queue, encode_canonical(body), auth)[0], 400)
                    self.assertFalse(control.calls)
                    # Duplicate framing or auth must never reach the adapter.
                    raw = encode_canonical(body)
                    for duplicate in ("Authorization", "Content-Length", "Host"):
                        conn = HTTPSConnection("127.0.0.1", server.server_port, context=context, timeout=5)
                        try:
                            conn.putrequest("POST", queue)
                            for field, value in {**json_headers, "Content-Length": str(len(raw))}.items():
                                conn.putheader(field, value)
                                if field == duplicate:
                                    conn.putheader(field, value)
                            if duplicate == "Host":
                                conn.putheader("Host", f"127.0.0.1:{server.server_port}")
                            conn.endheaders(raw)
                            response = conn.getresponse()
                            self.assertIn(response.status, (400, 403))
                            response.read()
                        finally:
                            conn.close()
                    self.assertFalse(control.calls)

                    stale = encode_canonical({**body, "expected_manifest_sha256": "b" * 64})
                    self.assertEqual(request("POST", queue, stale, json_headers)[0], 503)
                    self.assertIsNone(control.mailbox.pending())
                    status, receipt = request("POST", queue, encode_canonical(body), json_headers)
                    self.assertEqual(status, 200)
                    self.assertEqual(receipt["value"], control.mailbox.pending())
                    self.assertEqual(receipt["value"]["status"], "queued")
                    self.assertEqual(request("POST", queue, encode_canonical(body), json_headers), (200, receipt))
                    self.assertEqual(request("POST", queue, encode_canonical({**body, "request_id": new_id()}), json_headers)[0], 503)
                    self.assertEqual(request("DELETE", queue, headers=auth)[0], 405)
                    self.assertEqual(control.mailbox.pending()["request_id"], request_id)
                finally:
                    server.shutdown()
                    thread.join(3)
