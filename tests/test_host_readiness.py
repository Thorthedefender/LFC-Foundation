"""Host-only bounded startup/health behavior; no actual provider or network."""
from io import BytesIO
from pathlib import Path
from subprocess import Popen, PIPE
from time import monotonic
import json
from http.server import HTTPServer, BaseHTTPRequestHandler
from threading import Thread
from urllib.request import build_opener, ProxyHandler
import ssl
import sys
from unittest import TestCase
from urllib.error import HTTPError, URLError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from bench_update.readiness import (bounded_health, read_startup, verify_endpoint,
    TransientHealth, MAX_STARTUP_LINE, NoRedirect)
from lfc_foundation.ecosystem.manifest import ReleaseError


class HostReadinessTests(TestCase):
    def test_transient_retries_but_semantic_tls_and_deadline_fail_closed(self):
        now = [0.0]
        calls = []
        def probe(deadline):
            calls.append(deadline)
            if len(calls) < 3:
                raise TransientHealth()
        self.assertTrue(bounded_health(probe, clock=lambda: now[0],
            pause=lambda s: now.__setitem__(0, now[0] + s), seconds=1))
        self.assertEqual(len(calls), 3)
        calls.clear()
        def permanent(deadline):
            calls.append(deadline)
            raise ReleaseError("Wrong version.")
        self.assertFalse(bounded_health(permanent, clock=lambda: now[0],
            pause=lambda s: now.__setitem__(0, now[0] + s), seconds=1))
        self.assertEqual(len(calls), 1)
        def never(deadline):
            raise TransientHealth()
        self.assertFalse(bounded_health(never, clock=lambda: now[0],
            pause=lambda s: now.__setitem__(0, now[0] + s), seconds=1))

    def test_endpoint_rejects_wrong_version_tls_and_status(self):
        expected = ("service", "version", "foundation")
        class Response(BytesIO):
            status = 200
        class Opener:
            def __init__(self, value):
                self.value = value
            def open(self, url, timeout):
                if isinstance(self.value, Exception):
                    raise self.value
                return Response(json.dumps(self.value).encode())
        good = {"ready": True, "service": expected[0], "version": expected[1],
                "foundation_version": expected[2]}
        verify_endpoint(Opener(good), "https://127.0.0.1:1234/readyz", expected, 1)
        for error in (URLError(ConnectionRefusedError()), TimeoutError(), ConnectionResetError()):
            with self.assertRaises(TransientHealth):
                verify_endpoint(Opener(error), "test", expected, 1)
        for value in ({**good, "ready": False}, {**good, "ready": 1}, {**good, "version": "bad"},
                      URLError(ssl.SSLCertVerificationError()), HTTPError("test", 503, "down", {}, None)):
            with self.assertRaises(ReleaseError):
                verify_endpoint(Opener(value), "test", expected, 1)

    def test_actual_redirect_denied_without_following(self):
        calls=[]
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                calls.append(self.path)
                if self.path=="/redirect":
                    self.send_response(302);self.send_header("Location","/readyz");self.end_headers()
                else:
                    value=b'{"ready":true,"service":"svc","version":"v","foundation_version":"f"}'
                    self.send_response(200);self.send_header("Content-Length",str(len(value)));self.end_headers();self.wfile.write(value)
        with HTTPServer(("127.0.0.1",0),Handler) as server:
            worker=Thread(target=server.serve_forever,daemon=True);worker.start()
            try:
                opener=build_opener(ProxyHandler({}),NoRedirect());origin=f"http://127.0.0.1:{server.server_port}"
                with self.assertRaises(ReleaseError):
                    verify_endpoint(opener,origin+"/redirect",("svc","v","f"),1)
                self.assertEqual(calls,["/redirect"])
                verify_endpoint(opener,origin+"/readyz",("svc","v","f"),1)
            finally:
                server.shutdown();worker.join(3)

    def test_startup_line_complete_and_bounded(self):
        snippets = (
            ('import sys,time;sys.stdout.write("{\\"host\\":");sys.stdout.flush();time.sleep(.05);print("\\"127.0.0.1\\",\\"port\\":1234}")', 1234),
            ('import sys;sys.stdout.write("x"*9000);sys.stdout.flush()', None),
            ('print("{\\"host\\":\\"0.0.0.0\\",\\"port\\":1234}")', None),
            ('import sys,time;sys.stdout.write("{");sys.stdout.flush();time.sleep(2)', None),
        )
        for code, expected in snippets:
            with self.subTest(code=code):
                with Popen([sys.executable, "-c", code], stdout=PIPE, stderr=PIPE) as proc:
                    try:
                        if expected is not None:
                            self.assertEqual(read_startup(proc, deadline=monotonic()+1), expected)
                        else:
                            with self.assertRaises(ReleaseError):
                                read_startup(proc, deadline=monotonic()+.25)
                    finally:
                        if proc.poll() is None:
                            proc.terminate()
                        proc.wait(timeout=3)
