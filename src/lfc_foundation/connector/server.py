"""A small single-origin verified HTTPS connector reference.

Loopback or explicit private bounded test allowlist only. Separate fixed client lanes, no provider proxy, no public
enrollment, narrow fixed owning-provider dispatch only, no owner or ordinary account credentials in request logs.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from time import monotonic
import re
from .provider_dispatch import AccountProviderDispatch
from ..ecosystem.lan_bridge import MAX_BODY, BenchBinding

from ..config import Config, validate_config
from ..identity.errors import IdentityError
from ..security import TlsServerPolicy
from .accounts import AccountPairing

MAX_REQUEST = 2048


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate field.")
        obj[key] = value
    return obj


class LocalConnector(HTTPServer):
    def __init__(self, config, tls, lanes, *, port=0, timer=monotonic, dispatch=None, binding=None):
        if (type(config) is not Config or config.profile != "test" or type(tls) is not TlsServerPolicy
                or tls.minimum_version != "1.3" or type(lanes) not in (tuple, list)
                or not 1 <= len(lanes) <= 8 or type(port) is not int or not 0 <= port <= 65535):
            raise ValueError("Isolated TLS 1.3 test connector required.")
        validate_config({"schema_version": config.schema_version, "profile": config.profile,
                         "log_level": config.log_level})
        self.lanes = {}
        audiences = set()
        for lane in lanes:
            if (type(lane) is not AccountPairing or lane.client in self.lanes or lane.policy.audience in audiences):
                raise ValueError("Separate exact client/audience required.")
            self.lanes[lane.client] = lane
            audiences.add(lane.policy.audience)
        if dispatch is not None and (type(dispatch) is not AccountProviderDispatch or
                dict(dispatch.accounts)!=self.lanes):
            raise ValueError("Exact linked account/provider dispatch configuration required.")
        self.dispatch=dispatch
        self.binding=binding if binding is not None else BenchBinding("127.0.0.1",("127.0.0.1",),900,True)
        if type(self.binding) is not BenchBinding or not 60<=self.binding.lifetime_seconds<=900:
            raise ValueError("Explicit bounded private synthetic connection binding required.")
        self.timer, self.attempts = timer, []
        self.deadline=timer()+self.binding.lifetime_seconds
        paired = tls.context()
        super().__init__((self.binding.bind, port), ConnectorHandler)
        self.authority = f"{self.binding.bind}:{self.server_port}"
        self.origin = "https://" + self.authority
        self._tls = paired

    def active(self):
        return self.timer()<self.deadline

    def get_request(self):
        peer, addr = super().get_request()
        try:
            if not self.active() or addr[0] not in self.binding.allowed_clients:
                raise OSError("Synthetic connection peer or lifetime denied.")
            peer.settimeout(4)
            return self._tls.wrap_socket(peer, server_side=True), addr
        except BaseException:
            peer.close()
            raise

    def handle_error(self, request, client_address):
        # Do not let the framework print exception details or client data.
        return

    def allow_exchange(self):
        now = self.timer()
        self.attempts = [old for old in self.attempts if now-old < 60]
        if len(self.attempts) >= 20:
            return False
        self.attempts.append(now)
        return True


class ConnectorHandler(BaseHTTPRequestHandler):
    server_version = "LFC-synthetic-connector"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _reply(self, status, payload):
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        self._raw_reply(status,body,"application/json")

    def _raw_reply(self,status,body,content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _local(self):
        return (self.server.active() and self.client_address[0] in self.server.binding.allowed_clients and
                self.headers.get_all("Host") == [self.server.authority] and
                not any(self.headers.get(h) is not None for h in (
                    "Cookie", "Origin", "Forwarded", "X-Forwarded-For", "X-LFC-Reg-Proof", "Proxy-Authorization", "Transfer-Encoding", "Content-Encoding", "Expect", "Upgrade")))

    def _route(self):
        parts = self.path.split("/")
        if len(parts) != 5 or parts[:3] != ["", "connection", "v1"]:
            return None, None
        return self.server.lanes.get(parts[3]), parts[4]

    def _token(self):
        values = self.headers.get_all("Authorization") or []
        if len(values) != 1 or not values[0].startswith("Bearer "):
            raise IdentityError("CONNECT_DENIED", "Access proof required.")
        return values[0][len("Bearer "):]

    def _data(self):
        lengths = self.headers.get_all("Content-Length") or []
        if (len(lengths) != 1 or not lengths[0].isdigit() or not 0 < int(lengths[0]) <= MAX_REQUEST
                or self.headers.get_all("Content-Type") != ["application/json"]):
            raise ValueError("Bad request framing.")
        limit = int(lengths[0])
        body = self.rfile.read(limit)
        if len(body) != limit:
            raise ValueError("Truncated request.")
        parsed = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
        if type(parsed) is not dict:
            raise ValueError("Expected request object.")
        return parsed

    def _provider(self):
        match=re.fullmatch(r"/connection/v1/([a-z-]+)/provider/([a-z-]+)(/.*)",self.path)
        if match is None:
            return False
        if self.server.dispatch is None:
            self._reply(404,{"code":"NOT_FOUND"});return True
        if not self._local() or len(self.path)>1024:
            self._reply(403,{"code":"CONNECTION_DENIED"});return True
        client,lane,path=match.groups()
        try:
            token=None if client=="public" else self._token()
            if client=="public" and self.headers.get("Authorization") is not None:
                raise IdentityError("CONNECTION_DENIED","Public credential denied.")
            body=None
            if self.command=="POST":
                length=self.headers.get_all("Content-Length") or []
                if (len(length)!=1 or not re.fullmatch(r"[1-9][0-9]{0,4}",length[0]) or not 1<=int(length[0])<=MAX_BODY
                        or self.headers.get_all("Content-Type")!=["application/json"]):
                    raise ValueError("Request invalid.")
                size=int(length[0]);body=self.rfile.read(size)
                if len(body)!=size:raise ValueError("Request invalid.")
            elif self.headers.get("Content-Length") is not None:
                raise ValueError("Unexpected body.")
            result=self.server.dispatch.call(client,token,lane,self.command,path,body)
            self._raw_reply(result.status,result.body,result.content_type)
        except IdentityError:
            self._reply(403,{"code":"CONNECTION_DENIED"})
        except (ValueError,TimeoutError,OSError):
            self._reply(400,{"code":"REQUEST_INVALID"})
        return True

    def do_GET(self):
        if self._provider():return
        if not self._local() or self.headers.get("Content-Length") is not None:
            return self._reply(403, {"code": "CONNECTION_DENIED"})
        if self.path == "/connection/v1/status":
            if self.headers.get("Authorization") is not None:
                return self._reply(403, {"code": "CONNECTION_DENIED"})
            return self._reply(200, {"protocol": 1, "mode": "synthetic-only", "tls": "1.3",
                                     "account_clients": sorted(self.server.lanes)})
        lane, verb = self._route()
        if lane is None or verb not in ("session","profile"):
            return self._reply(404, {"code": "NOT_FOUND"})
        try:
            if verb=="profile":
                if self.server.dispatch is None:return self._reply(404,{"code":"NOT_FOUND"})
                profile=self.server.dispatch.profile(lane.client,self._token())
                profile["remaining_bench_seconds"]=max(0,int(self.server.deadline-self.server.timer()))
                return self._reply(200,profile)
            principal = lane.authenticate(self._token())
            return self._reply(200, {"actor_id": principal.actor_id, "realm": principal.realm,
                                     "audience": principal.audience, "expires_at": principal.expires_at})
        except IdentityError:
            return self._reply(403, {"code": "CONNECTION_DENIED"})

    def do_POST(self):
        if self._provider():return
        if not self._local():
            return self._reply(403, {"code": "CONNECTION_DENIED"})
        lane, verb = self._route()
        if lane is None or verb not in ("exchange", "logout"):
            return self._reply(404, {"code": "NOT_FOUND"})
        try:
            data = self._data()
            if verb == "exchange":
                if self.headers.get("Authorization") is not None or set(data) != {"code"}:
                    return self._reply(400, {"code": "REQUEST_INVALID"})
                if not self.server.allow_exchange():
                    return self._reply(429, {"code": "PAIR_RATE_LIMIT"})
                session = lane.exchange(data["code"])
                return self._reply(200, {"access_token": session.token, "actor_id": session.actor_id,
                                         "realm": session.realm, "audience": session.audience,
                                         "expires_at": session.expires_at})
            if data:
                return self._reply(400, {"code": "REQUEST_INVALID"})
            lane.logout(self._token())
            return self._reply(200, {"status": "logged-out"})
        except IdentityError:
            return self._reply(403, {"code": "CONNECTION_DENIED"})
        except (ValueError, UnicodeError, TimeoutError, RecursionError):
            return self._reply(400, {"code": "REQUEST_INVALID"})
