"""Bounded, explicit test-only native LAN to TLS-loopback bridge.

Domain providers remain the authorities. No public route, arbitrary proxy,
credential logging, cookie sessions, external DNS or production identity.
"""
from dataclasses import dataclass
from http.client import HTTPSConnection, HTTPException
from http.server import HTTPServer, BaseHTTPRequestHandler
from ipaddress import IPv4Address, IPv4Network
import re
import ssl
from time import monotonic
from .lan_routes import BenchLane
from ..config import Config
from ..security import TlsClientPolicy, TlsServerPolicy

PRIVATE=tuple(IPv4Network(s) for s in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
PROOF=re.compile(r"[!-~]{1,4096}")
MAX_BODY=32768

def private_ipv4(value):
    """Literal RFC1918 only. No DNS, loopback, wildcard, multicast or public targets."""
    if type(value) is not str:raise ValueError("Literal private IPv4 required.")
    address=IPv4Address(value)
    if str(address)!=value or not any(address in n for n in PRIVATE):raise ValueError("Literal private IPv4 required.")
    return value

@dataclass(frozen=True)
class BenchBinding:
    bind: str
    allowed_clients: tuple[str,...]
    lifetime_seconds: int
    loopback_probe: bool=False

    def __post_init__(self):
        if type(self.loopback_probe) is not bool or type(self.allowed_clients) is not tuple or not 1<=len(self.allowed_clients)<=8 or len(set(self.allowed_clients))!=len(self.allowed_clients):
            raise ValueError("Explicit test client allowlist required.")
        if type(self.lifetime_seconds) is not int or not 1<=self.lifetime_seconds<=1800:
            raise ValueError("Bounded test lifetime required.")
        if self.loopback_probe:
            if self.bind!="127.0.0.1" or self.allowed_clients!=("127.0.0.1",):
                raise ValueError("Local probe is loopback only.")
        else:
            private_ipv4(self.bind)
            for client in self.allowed_clients:private_ipv4(client)

class NativeBenchBridge(HTTPServer):
    allow_reuse_address=False
    request_queue_size=4

    def __init__(self,config,*,binding,lane,upstream_port,upstream_tls,client_tls,port=0):
        if (type(config) is not Config or config.profile!="test" or type(binding) is not BenchBinding or type(lane) is not BenchLane
            or type(upstream_tls) is not TlsClientPolicy or upstream_tls.ca_file is None or type(client_tls) is not TlsServerPolicy
            or type(upstream_port) is not int or not 1<=upstream_port<=65535 or type(port) is not int or not 0<=port<=65535):
            raise ValueError("Explicit synthetic bench scope and pinned TLS required.")
        self.binding=binding;self.lane=lane;self.upstream_port=upstream_port
        self.upstream_context=upstream_tls.context();self.client_context=client_tls.context()
        self.expires=monotonic()+binding.lifetime_seconds
        super().__init__((binding.bind,port),BridgeHandler)

    def active(self):return monotonic()<self.expires

    def get_request(self):
        sock,address=super().get_request()
        try:
            if not self.active() or address[0] not in self.binding.allowed_clients:
                raise OSError("Bench client or lifetime denied.")
            sock.settimeout(4)
            return self.client_context.wrap_socket(sock,server_side=True),address
        except BaseException:sock.close();raise

    def handle_error(self,request,address):
        # Never log a request, path, bearer proof, token or peer address.
        return

class BridgeHandler(BaseHTTPRequestHandler):
    server_version="LFC-Private-Bench";sys_version="";protocol_version="HTTP/1.0"

    def log_message(self,*args):pass

    def _respond(self,status,body=b'{"code":"BENCH_REQUEST_DENIED"}',content_type="application/json"):
        self.send_response(status);self.send_header("Content-Type",content_type)
        self.send_header("Cache-Control","no-store");self.send_header("Connection","close")
        self.send_header("X-Content-Type-Options","nosniff");self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        if self.command!="HEAD":self.wfile.write(body)
        self.close_connection=True

    def send_error(self,code,message=None,explain=None):
        self._respond(code)
    def handle_expect_100(self):
        self._respond(417);return False

    def _one(self,header):
        values=self.headers.get_all(header,[])
        if len(values)>1:raise ValueError("Duplicate header.")
        return values[0] if values else None

    def _forward(self):
        if not self.server.active():return self._respond(503)
        route=self.server.lane.route(self.command,self.path)
        if route is None:return self._respond(404)
        try:
            if self._one("Host")!=f"{self.server.binding.bind}:{self.server.server_port}":raise ValueError()
            if any(self.headers.get_all(h,[]) for h in ("Cookie","Transfer-Encoding","Proxy-Authorization","Expect","Upgrade","Content-Encoding")):raise ValueError()
            auth=self._one("Authorization");reg=self._one("X-LFC-Reg-Proof")
            if route.proof=="none":
                if auth is not None or reg is not None:raise ValueError()
            else:
                if auth is None or not auth.startswith("Bearer ") or not PROOF.fullmatch(auth[7:]):raise ValueError()
                if route.proof=="single" and reg is not None:raise ValueError()
                if route.proof=="paired" and reg is None:raise ValueError()
                if reg is not None and not PROOF.fullmatch(reg):raise ValueError()
            headers={"Accept":route.content_type,"Connection":"close"}
            if auth is not None:headers["Authorization"]=auth
            if reg is not None:headers["X-LFC-Reg-Proof"]=reg
            length=self._one("Content-Length");content_type=self._one("Content-Type")
            body=None
            if self.command=="POST":
                if content_type!="application/json" or length is None or not re.fullmatch(r"[1-9][0-9]{0,4}",length):raise ValueError()
                size=int(length)
                if not 1<=size<=MAX_BODY:raise ValueError()
                body=self.rfile.read(size)
                if len(body)!=size:raise ValueError()
                headers.update({"Content-Type":"application/json","Content-Length":length})
            elif length not in (None,"0") or content_type not in (None,"application/json"):raise ValueError()
        except (ValueError,OSError):return self._respond(400)
        if not self.server.active():return self._respond(503)
        upstream=HTTPSConnection("127.0.0.1",self.server.upstream_port,context=self.server.upstream_context,timeout=4)
        try:
            upstream.request(self.command,self.path,body=body,headers=headers)
            result=upstream.getresponse()
            lengths=result.headers.get_all("Content-Length",[])
            types=result.headers.get_all("Content-Type",[])
            if (not (200<=result.status<300 or 400<=result.status<=599) or len(lengths)!=1
              or len(types)!=1 or not re.fullmatch(r"[0-9]{1,8}",lengths[0])
              or result.headers.get("Transfer-Encoding") is not None or result.headers.get("Content-Encoding") is not None
              or result.headers.get("Set-Cookie") is not None):
                raise ValueError()
            expected=route.content_type if result.status==200 else "application/json"
            if types[0]!=expected or int(lengths[0])>route.response_limit:raise ValueError()
            data=result.read(route.response_limit+1)
            if len(data)!=int(lengths[0]) or len(data)>route.response_limit:raise ValueError()
            status=result.status
        except (HTTPException,OSError,ValueError,ssl.SSLError):return self._respond(502)
        finally:upstream.close()
        if not self.server.active():return self._respond(503)
        self._respond(status,data,expected)
    do_GET=do_POST=_forward
    def denied(self):self._respond(405)
    do_HEAD=do_PATCH=do_DELETE=do_OPTIONS=do_PUT=do_CONNECT=do_TRACE=denied
