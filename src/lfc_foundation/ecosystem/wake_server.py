"""Test-only, dedicated local supervisor check request lane.

A caller with this service proof can only review the committed host manifest
and queue one earlier *normal* CI check. It cannot select a candidate, approve
or activate a release, launch CI, or access production. The trusted host
adapter retains its own journal, mailbox, replay and session safeguards.
"""
from hmac import compare_digest
from http.server import HTTPServer, BaseHTTPRequestHandler
import re
from time import time

from ..security import SecretValue, TlsServerPolicy
from ..values import decode_canonical, encode_canonical, parse_id

WAKE_CONTRACT_VERSION = "1.0.0"
_TOKEN = re.compile(rb"[A-Za-z0-9_-]{32,128}")
_HASH = re.compile(r"[a-f0-9]{64}")
_MAX_BODY = 512
_RESULTS = frozenset({
    "activated", "current", "rollback-verified", "manual-recovery-required",
    "activation-error", "stage-denied", "ci-denied", "preflight-denied",
    "replay-denied", "source-unavailable", "verify-denied", "busy",
})


class TestWakeControl:
    """Trusted host-local test adapter; no caller-provided code or path."""

    def review(self):
        raise NotImplementedError

    def queue(self, request_id, expected_manifest_sha256):
        raise NotImplementedError


def _hash(value):
    if type(value) is not str or not _HASH.fullmatch(value):
        raise ValueError("Exact manifest checksum required.")
    return value


def validate_review(value):
    if (type(value) is not dict or set(value) != {"manifest_sha256", "sequence", "release_id"}
            or type(value["sequence"]) is not int or not 1 <= value["sequence"] <= 2147483647):
        raise ValueError("Exact committed wake review required.")
    _hash(value["manifest_sha256"])
    parse_id(value["release_id"])
    return value


def validate_receipt(value, request_id, expected):
    if (type(value) is not dict or set(value) != {
            "request_id", "manifest_sha256", "queued_at", "expires_at",
            "claimed_at", "status", "result"}
            or value["request_id"] != parse_id(request_id)
            or value["manifest_sha256"] != _hash(expected)
            or type(value["queued_at"]) is not int
            or type(value["expires_at"]) is not int
            or not 0 <= value["queued_at"] < value["expires_at"]
            or value["expires_at"] - value["queued_at"] != 1800
            or type(value["status"]) is not str or value["status"] not in {
                "queued", "processing", "processed", "expired", "stale", "abandoned"}):
        raise ValueError("Invalid wake receipt.")
    claimed = value["claimed_at"]
    if value["status"] in ("processing", "processed", "abandoned"):
        if type(claimed) is not int or not value["queued_at"] <= claimed < value["expires_at"]:
            raise ValueError("Invalid wake claim.")
    elif claimed is not None:
        raise ValueError("Unexpected wake claim.")
    if value["status"] == "processed":
        if type(value["result"]) is not str or value["result"] not in _RESULTS:
            raise ValueError("Invalid wake result.")
    elif value["result"] is not None:
        raise ValueError("Unexpected wake result.")
    return value


class TestWakeServer(HTTPServer):
    """Fixed loopback HTTPS and a dedicated proof distinct from status."""

    def __init__(self, control, secret, tls, org, event, *, profile, clock=time):
        if (profile != "test" or not isinstance(control, TestWakeControl)
                or type(secret) is not SecretValue or not _TOKEN.fullmatch(secret.reveal_bytes())
                or type(tls) is not TlsServerPolicy):
            raise ValueError("Explicit isolated wake provider required.")
        self.control, self.secret, self.clock = control, secret, clock
        self.org, self.event = parse_id(org), parse_id(event)
        self.route = f"/internal/bench-check/v1/orgs/{self.org}/events/{self.event}"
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

    def authorized(self, path):
        auth = self.headers.get("Authorization", "")
        target = self.requestline.split()
        forbidden = ("Cookie", "Transfer-Encoding", "Forwarded", "X-Forwarded-For",
                     "X-Forwarded-Host", "X-Forwarded-Proto", "Proxy-Authorization",
                     "Origin", "Expect")
        if (self.path != path or len(target) != 3 or target[1] != path
                or self.headers.get_all("Host", []) != [f"127.0.0.1:{self.server.server_port}"]
                or len(self.headers.get_all("Authorization", [])) != 1
                or not auth.startswith("Bearer ")
                or any(self.headers.get(name) is not None for name in forbidden)):
            return False
        try:
            proof = auth[7:].encode("ascii")
        except UnicodeError:
            return False
        return bool(_TOKEN.fullmatch(proof)) and compare_digest(proof, self.server.secret.reveal_bytes())

    def envelope(self, operation, value):
        return {"contract_version": WAKE_CONTRACT_VERSION, "profile": "test",
                "org_id": self.server.org, "event_id": self.server.event,
                "sampled_at_epoch": int(self.server.clock()), "operation": operation,
                "value": value}

    def do_GET(self):
        if (not self.authorized(self.server.route + "/review")
                or self.headers.get("Content-Length") is not None):
            return self.respond(403, {"code": "DENIED"})
        try:
            value = validate_review(self.server.control.review())
            payload = self.envelope("review", value)
        except Exception:
            return self.respond(503, {"code": "UNAVAILABLE"})
        return self.respond(200, payload)

    def do_POST(self):
        if not self.authorized(self.server.route + "/queue"):
            return self.respond(403, {"code": "DENIED"})
        sizes = self.headers.get_all("Content-Length", [])
        content = self.headers.get_all("Content-Type", [])
        if (len(sizes) != 1 or not re.fullmatch(r"[1-9][0-9]{0,2}", sizes[0])
                or int(sizes[0]) > _MAX_BODY or content != ["application/json"]):
            return self.respond(400, {"code": "DENIED"})
        try:
            raw = self.rfile.read(int(sizes[0]))
            if len(raw) != int(sizes[0]):
                raise ValueError("Incomplete wake request.")
            body = decode_canonical(raw)
            if type(body) is not dict or set(body) != {"request_id", "expected_manifest_sha256"}:
                raise ValueError("Exact wake request required.")
            request_id = parse_id(body["request_id"])
            expected = _hash(body["expected_manifest_sha256"])
        except Exception:
            return self.respond(400, {"code": "DENIED"})
        try:
            value = validate_receipt(self.server.control.queue(request_id, expected), request_id, expected)
            payload = self.envelope("queue", value)
        except Exception:
            return self.respond(503, {"code": "UNAVAILABLE"})
        return self.respond(200, payload)

    def deny(self):
        self.respond(405, {"code": "DENIED"})

    do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = deny
