"""Real loopback HTTP, shared controller and synthetic-only browser actions."""
from pathlib import Path
from hashlib import sha256
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlencode
import http.client
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/operator"))
from pi2_console import OperatorController
from pi2_web_console import LocalTiles, LocalAccess


class FakeController:
    def __init__(self):
        self.calls = []

    def status(self):
        return "Test status <unsafe>"

    def logs(self):
        return "Private log <script>"

    def verify_kit(self):
        return "Matched 75 file checksums."

    def start_diagnostic(self):
        self.calls.append(("diagnostic",))

    def start_bench(self, bind, clients):
        self.calls.append(("bench", bind, clients))

    def stop(self):
        self.calls.append(("stop",))
        return "Stopped."


class LocalTileTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.controller = FakeController()
        self.server = LocalTiles(self.controller, clock=lambda: self.now)
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.cookie = None

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(3)
        self.server.server_close()

    def request(self, method, path="/", form=None, *, headers=None, origin=True):
        h = dict(headers or {})
        if self.cookie:
            h.setdefault("Cookie", self.cookie)
        body = None
        if form is not None:
            if origin:
                h.setdefault("Origin", self.server.origin)
            h.setdefault("Content-Type", "application/x-www-form-urlencoded")
            body = urlencode(form)
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            conn.request(method, path, body, h)
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read().decode()
        finally:
            conn.close()

    def login(self):
        code = self.server.access.code
        status, headers, body = self.request("POST", "/signin", {"code": code})
        self.assertEqual(status, 303)
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        self.assertIn("SameSite=Strict", headers["Set-Cookie"])
        self.assertNotIn(code, body)
        self.cookie = headers["Set-Cookie"].split(";", 1)[0]
        return code

    def csrf(self):
        status, headers, body = self.request("GET")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("<unsafe>", body)
        return re.search(r"name='csrf' value='([^']+)'", body)[1]

    def test_actual_session_tiles_diagnostics_bench_stop(self):
        self.assertEqual(self.request("GET", "/logs")[0], 403)
        self.assertEqual(self.request("GET")[0], 200)
        code = self.login()
        token = self.csrf()
        self.assertEqual(self.request("POST", "/action", {"action": "diagnostic", "csrf": token})[0], 303)
        self.assertEqual(self.request("POST", "/action", {"action": "diagnostic", "csrf": token})[0], 403)
        self.assertEqual(self.request("POST", "/action", {"action": "bench", "csrf": self.csrf(),
                         "bind": "192.168.1.143", "clients": "192.168.1.195 192.168.1.65"})[0], 303)
        self.assertEqual(self.request("POST", "/action", {"action": "stop", "csrf": self.csrf()})[0], 303)
        self.assertEqual(self.request("POST", "/action", {"action": "verify", "csrf": self.csrf()})[0], 303)
        self.assertIn("Matched 75 file checksums.", self.request("GET")[2])
        self.assertEqual(self.controller.calls, [
            ("diagnostic",), ("bench", "192.168.1.143", ["192.168.1.195", "192.168.1.65"]), ("stop",)])
        self.assertIn("&lt;script&gt;", self.request("GET", "/logs")[2])
        self.assertEqual(self.request("POST", "/signin", {"code": code})[0], 403)
        self.assertEqual(self.request("POST", "/action", {"action": "signout", "csrf": self.csrf()})[0], 303)
        self.assertEqual(self.request("GET", "/logs")[0], 403)

    def test_host_origin_csrf_and_no_arbitrary_commands(self):
        self.assertEqual(self.request("GET", headers={"Host": "evil.example"})[0], 403)
        self.assertEqual(self.request("GET", headers={"X-Forwarded-For": "192.168.1.5"})[0], 403)
        self.assertEqual(self.request("POST", "/signin", {"code": self.server.access.code}, origin=False)[0], 403)
        self.login()
        token = self.csrf()
        self.assertEqual(self.request("POST", "/action", {"action": "stop", "csrf": token},
                                      headers={"Origin": "http://evil.invalid"})[0], 403)
        self.assertEqual(self.request("POST", "/action", {"action": "stop", "csrf": "no"})[0], 403)
        self.assertEqual(self.request("POST", "/action", {"action": "shell", "csrf": token})[0], 400)
        self.assertEqual(self.request("GET", "/owner")[0], 404)
        self.assertEqual(self.controller.calls, [])

    def test_expiry_locks_access(self):
        self.login()
        csrf = self.csrf()
        self.now += 900
        self.assertEqual(self.request("POST", "/action", {"action": "stop", "csrf": csrf})[0], 403)
        self.assertEqual(self.request("GET", "/logs")[0], 403)

    def test_attempt_limit(self):
        access = LocalAccess(clock=lambda: self.now)
        correct = access.code
        for _ in range(8):
            self.assertFalse(access.sign_in("incorrect"))
        self.assertFalse(access.sign_in(correct))


class SharedOperatorTests(unittest.TestCase):
    def test_one_frontend_and_immutable_wrappers(self):
        with TemporaryDirectory() as td:
            home = Path(td)
            kit = home / "kit"
            kit.mkdir()
            for name in ("run-pi2-update-test.sh", "run-pi2-native-bench.sh"):
                (kit / name).write_text("exit 0\n")
            (kit/"SHA256SUMS.txt").write_text("".join(sha256(f.read_bytes()).hexdigest()+"  "+f.name+"\n" for f in sorted(kit.iterdir())))
            controller = OperatorController(kit, home=home)
            try:
                with self.assertRaises(ValueError):
                    OperatorController(kit, home=home)
                controller.start_diagnostic()
                self.assertEqual(controller.last.process.wait(timeout=3), 0)
                self.assertIn("code 0", controller.status())
                self.assertEqual((kit / "run-pi2-update-test.sh").read_text(), "exit 0\n")
            finally:
                controller.close()
            next_controller = OperatorController(kit, home=home)
            self.assertTrue(next_controller.close())
