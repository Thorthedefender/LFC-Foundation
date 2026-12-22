"""Exact, signed development-test artifacts over an explicit private bench port.

No credential, path-to-file mapping, arbitrary file reads, installer or live data.
"""
from dataclasses import dataclass
from hashlib import sha256
from http.server import HTTPServer,BaseHTTPRequestHandler
from time import monotonic,time
from types import MappingProxyType

from .lan_bridge import BenchBinding
from .manifest import NATIVE,verify_release,verify_compatibility,MAX_MANIFEST
from .native_receipt import verify_receipt,verify_receipt_binding,MAX_RECEIPT
from .native_p256 import verify_p256_receipt
from ..release.artifacts import read_artifact
from ..security import TlsServerPolicy
from ..config import Config

@dataclass(frozen=True)
class OfferSet:
    profile: object
    bodies: object

def exact_offers(directory,expected_manifest,expected_host_key,expected_p256,*,clock=time):
    raw=read_artifact(directory,"manifest.json",MAX_MANIFEST)
    public=read_artifact(directory,"test-public-key.bin",32)
    companion=read_artifact(directory,"native-p256-test-public-key.bin",65)
    if (sha256(raw).hexdigest(),sha256(public).hexdigest(),sha256(companion).hexdigest())!=(expected_manifest,expected_host_key,expected_p256):
        raise ValueError("Exact native offer trust pin mismatch.")
    release=verify_release(raw,read_artifact(directory,"manifest.ed25519",64),public,channel="development-test",host_platform="linux-armv7-cpython313",clock=clock)
    verify_compatibility(read_artifact(directory,"compatibility.json",MAX_MANIFEST),release)
    by={row["id"]:row for row in release["artifacts"]}
    if sum(by[lane]["size"] for lane in NATIVE)>64*1024*1024:raise ValueError("Native test lane memory budget exceeded.")
    bodies={}
    for lane in NATIVE:
        row=by[lane];name=row["name"]
        receipt=read_artifact(directory,lane+".offer.json",MAX_RECEIPT);p256=read_artifact(directory,lane+".offer.p256",64)
        ctx=dict(lane=lane,identity=row["native"]["identity"],platform=row["platform"],channel=release["channel"],
                 host_platform=release["host_platform"],installed_version=row["version"],installed_sha256=row["sha256"],
                 minimum_sequence=release["sequence"],clock=clock)
        ed=verify_receipt(receipt,read_artifact(directory,lane+".offer.ed25519",64),public,**ctx)
        verify_receipt_binding(ed["receipt"],raw,release)
        verify=verify_p256_receipt(receipt,p256,companion,host_key_id=release["key_id"],**ctx)
        if verify!=ed or ed["install_allowed"] or ed["status"]!="current":raise ValueError("Native offer binding mismatch.")
        artifact=read_artifact(directory,name,row["size"])
        if len(artifact)!=row["size"] or sha256(artifact).hexdigest()!=row["sha256"]:raise ValueError("Native artifact changed.")
        for route,data,content in ((lane+".offer.json",receipt,"application/json"),(lane+".offer.p256",p256,"application/octet-stream"),(name,artifact,"application/octet-stream")):
            if route in bodies:raise ValueError("Native route ambiguity.")
            bodies[route]=(data,content)
    from ..values import decode_canonical
    expiry=min(decode_canonical(bodies[lane+".offer.json"][0])["expires_epoch"] for lane in NATIVE)
    return OfferSet(MappingProxyType({"update_channel":release["channel"],"update_host_platform":release["host_platform"],
                     "update_host_key_id":release["key_id"],"update_manifest_sha256":expected_manifest,"update_release_id":release["release_id"],
                     "update_public_point":companion.hex(),"update_sequence":release["sequence"],"expires_epoch":expiry}),MappingProxyType(bodies))

class NativeOfferBench(HTTPServer):
    allow_reuse_address=False
    request_queue_size=4
    def __init__(self,config,*,binding,offers,tls):
        if type(config) is not Config or config.profile!="test" or type(binding) is not BenchBinding or type(offers) is not OfferSet or type(tls) is not TlsServerPolicy:
            raise ValueError("Explicit private test offer source required.")
        self.binding=binding;self.offers=offers;self.context=tls.context()
        self.expires=monotonic()+min(binding.lifetime_seconds,offers.profile["expires_epoch"]-time())
        if self.expires<=monotonic():raise ValueError("Native offer expired.")
        super().__init__((binding.bind,0),Handler)
    def active(self):return monotonic()<self.expires and time()<self.offers.profile["expires_epoch"]
    def profile_fields(self):
        return {k:v for k,v in self.offers.profile.items() if k!="expires_epoch"}|{"port_update":self.server_port}
    def get_request(self):
        sock,address=super().get_request()
        try:
            if not self.active() or address[0] not in self.binding.allowed_clients:raise OSError("Native client or lifetime denied.")
            sock.settimeout(4)
            return self.context.wrap_socket(sock,server_side=True),address
        except BaseException:sock.close();raise
    def handle_error(self,request,address):pass

class Handler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"
    server_version="LFC-Test-Offers";sys_version=""
    def log_message(self,*args):pass
    def _reply(self,status,data=b"",content="application/octet-stream"):
        self.send_response(status);self.send_header("Content-Type",content);self.send_header("Content-Length",str(len(data)))
        self.send_header("Cache-Control","no-store");self.send_header("Connection","close");self.send_header("X-Content-Type-Options","nosniff")
        self.end_headers();self.close_connection=True
        if self.command!="HEAD" and data:
            try:self.wfile.write(data)
            except OSError:pass
    def send_error(self,code,message=None,explain=None):self._reply(code)
    def handle_expect_100(self):self._reply(417);return False
    def do_GET(self):
        if not self.server.active():return self._reply(503)
        expected=f"{self.server.binding.bind}:{self.server.server_port}"
        if self.headers.get_all("Host",[])!=[expected] or any(self.headers.get_all(name,[]) for name in
            ("Authorization","X-LFC-Reg-Proof","Cookie","Proxy-Authorization","Transfer-Encoding","Content-Length","Content-Encoding","Expect","Upgrade","Range")):
            return self._reply(400)
        prefix="/development-test/"
        name=self.path.removeprefix(prefix)
        if not self.path.startswith(prefix) or name not in self.server.offers.bodies:return self._reply(404)
        data,content=self.server.offers.bodies[name]
        if not self.server.active():return self._reply(503)
        self._reply(200,data,content)
    def denied(self):self._reply(405)
    do_POST=do_PUT=do_PATCH=do_DELETE=do_HEAD=do_OPTIONS=denied
