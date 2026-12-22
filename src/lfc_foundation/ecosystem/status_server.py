"""Separate test-only, authenticated, read-only host update status lane."""
from hmac import compare_digest
from http.server import HTTPServer, BaseHTTPRequestHandler
import re
from time import time

from ..security import SecretValue, TlsServerPolicy
from ..values import encode_canonical, parse_id
from .engine import HostUpdater

STATUS_CONTRACT_VERSION = "1.0.0"
_TOKEN = re.compile(rb"[A-Za-z0-9_-]{32,128}")


class TestStatusServer(HTTPServer):
    """A fixed registered host, organization, event and dedicated read proof."""

    def __init__(self, updater, secret, tls, org, event, *, profile, clock=time):
        if (profile != "test" or type(updater) is not HostUpdater or
                type(secret) is not SecretValue or not _TOKEN.fullmatch(secret.reveal_bytes()) or
                type(tls) is not TlsServerPolicy):
            raise ValueError("Explicit isolated status provider required.")
        self.updater, self.secret, self.clock = updater, secret, clock
        self.org, self.event = parse_id(org), parse_id(event)
        self.route = f"/internal/update-status/v1/orgs/{self.org}/events/{self.event}"
        self.context = tls.context()
        super().__init__(("127.0.0.1", 0), Handler)

    def get_request(self):
        connection, address = super().get_request()
        try:
            connection.settimeout(3)
            return self.context.wrap_socket(connection, server_side=True), address
        except BaseException:
            connection.close()
            raise


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def respond(self, status, payload):
        body = encode_canonical(payload)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if (self.path != self.server.route or len(self.headers.get_all("Authorization", [])) != 1 or
                not auth.startswith("Bearer ") or self.headers.get("Cookie") is not None or
                self.headers.get("Transfer-Encoding") is not None or self.headers.get("Content-Length") is not None):
            return self.respond(403, {"code": "DENIED"})
        try:
            proof = auth[7:].encode("ascii")
            if not _TOKEN.fullmatch(proof) or not compare_digest(proof, self.server.secret.reveal_bytes()):
                return self.respond(403, {"code": "DENIED"})
            report = self.server.updater.report()
            payload = {"contract_version": STATUS_CONTRACT_VERSION, "profile": "test",
                       "org_id": self.server.org, "event_id": self.server.event,
                       "sampled_at_epoch": int(self.server.clock()), "update": report}
        except Exception:
            return self.respond(503, {"code": "UNAVAILABLE"})
        return self.respond(200, payload)

    def deny(self):
        self.respond(405, {"code": "DENIED"})

    do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = deny
