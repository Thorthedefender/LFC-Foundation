"""Independent literal-loopback TEST outcome relay; no watcher or mutation."""
from datetime import datetime,timezone
from hashlib import sha256
from hmac import compare_digest
from http.server import HTTPServer
from ipaddress import IPv4Address
from pathlib import Path
from time import time
import json,signal

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.ecosystem.status_server import Handler as BaseHandler
from lfc_foundation.security import SecretValue,TlsServerPolicy
from bench_update.operator_status import read_status,_root
from bench_update.persistent_runtime import private_read
from bench_update.report_projection import read_report_snapshot
from bench_profile import load_profile,profile_digest
from owner_status_relay import _exact,HEX,TOKEN
from owner_wake_relay import _config

def require(condition):
    if not condition:raise ReleaseError("Independent reviewed TEST reports relay required")

def disjoint(a,b):return a!=b and a not in b.parents and b not in a.parents

def empty(status):
    return {"schema_version":1,"profile":"test","status":status,"observed_at":int(time()),
            "rows":[],"live_health_verified":False,"operations_enabled":False}

class Reader:
    def __init__(self,profile_path,profile_sha,profile,key,marker,check):
        self.path,self.sha,self.profile,self.key,self.marker,self.check=profile_path,profile_sha,profile,key,marker,check
        self.host=profile.bench_root/"host";self.cache=profile.bench_root/"cache"
    def verify(self):
        self.check()
        require(profile_digest(self.path)==self.sha and _exact(self.profile.trusted,self.profile.trusted_sha,32)==self.key)
        require(private_read(self.host,"host-binding.json",4096)==self.marker)
    def journal(self):
        self.verify()
        return read_status(self.host,self.cache,self.key,self.profile.host_platform)["journal"]
    def snapshot(self):
        try:
            journal=self.journal()
            require(journal["status"]=="available" and journal["current"] is not None)
            result=read_report_snapshot(self.cache)
            self.verify()
            return result
        except BlockingIOError:return empty("busy")
        except (OSError,ValueError,TypeError,KeyError,RuntimeError,ReleaseError):return empty("unavailable")

class Handler(BaseHandler):
    def do_GET(self):
        h=self.headers
        if (self.path!=self.server.route or h.get_all("Host")!=[self.server.authority]
                or len(h.get_all("Authorization",[]))!=1
                or any(n.lower().startswith("x-forwarded-") for n in h.keys())
                or any(h.get(n) is not None for n in ("Origin","Referer","Forwarded","Cookie","Proxy-Authorization","Content-Length","Transfer-Encoding"))):
            return self.respond(403,{"code":"DENIED"})
        try:
            auth=h["Authorization"]
            require(auth.startswith("Bearer ") and TOKEN.fullmatch(auth[7:].encode("ascii"))
                    and compare_digest(auth[7:].encode("ascii"),self.server.secret.reveal_bytes()))
        except (ValueError,UnicodeError,ReleaseError):return self.respond(403,{"code":"DENIED"})
        try:self.server.reader.verify()
        except Exception:return self.respond(503,{"code":"UNAVAILABLE"})
        return self.respond(200,{"contract_version":"1.0.0","profile":"test",
                                 "org_id":self.server.org,"event_id":self.server.event,
                                 "host_binding_sha256":sha256(self.server.reader.marker).hexdigest(),
                                 "bench_profile_sha256":self.server.reader.sha,"reports":self.server.reader.snapshot()})
    def send_error(self,code,message=None,explain=None):self.respond(code,{"code":"REQUEST_DENIED"})

class ReportsRelay(HTTPServer):
    def __init__(self,reader,secret,tls,org,event,port):
        require(type(reader) is Reader and type(secret) is SecretValue and TOKEN.fullmatch(secret.reveal_bytes())
                and type(tls) is TlsServerPolicy and tls.minimum_version=="1.3" and type(port) is int and 1<=port<=65535)
        self.reader,self.secret,self.org,self.event=reader,secret,org,event
        self.route=f"/internal/update-reports/v1/orgs/{org}/events/{event}"
        self.context=tls.context()
        super().__init__(("127.0.0.1",port),Handler)
        self.authority=f"127.0.0.1:{self.server_port}"
    def get_request(self):
        connection,address=super().get_request()
        try:
            require(address[0]=="127.0.0.1");connection.settimeout(3)
            return self.context.wrap_socket(connection,server_side=True),address
        except BaseException:connection.close();raise
    def handle_error(self,request,client_address):pass

def prepare(profile_path,profile_sha,report_config,report_sha,cert_sha,key_path,status_config,status_sha,host_sha,*,require_ready=True):
    profile_path=Path(profile_path).absolute();profile=load_profile(profile_path,expected_sha=profile_sha)
    public=_exact(profile.trusted,profile.trusted_sha,32);require(len(public)==32)
    report=_config(report_config,report_sha,"report_proof")
    status=_config(status_config,status_sha,"read_proof")
    rp,_,org,event,port,cert,cert_raw,proof,proof_raw=report
    sp,_,so,se,sport,scert,scert_raw,sproof,sproof_raw=status
    root=_root(profile.bench_root);host=_root(root/"host")
    marker=_exact(host/"host-binding.json",host_sha,4096,private=True)
    require((org,event)==(so,se) and port!=sport and disjoint(rp.parent,sp.parent)
            and disjoint(rp.parent,root) and disjoint(sp.parent,root)
            and proof_raw!=sproof_raw and cert_raw!=scert_raw)
    key_path=Path(key_path).absolute()
    require(key_path.resolve(strict=True)==key_path and key_path.parent==rp.parent
            and len({rp,sp,cert,scert,proof,sproof,key_path,profile_path,profile.cert,profile.key,profile.trusted})==11)
    try:
        parsed=x509.load_pem_x509_certificate(cert_raw);other=x509.load_pem_x509_certificate(scert_raw)
        require(HEX.fullmatch(cert_sha) and sha256(parsed.public_bytes(Encoding.DER)).hexdigest()==cert_sha
                and parsed.subject==parsed.issuer and parsed.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                and list(parsed.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)==[x509.IPAddress(IPv4Address("127.0.0.1"))]
                and parsed.not_valid_before_utc<=datetime.now(timezone.utc)<parsed.not_valid_after_utc
                and parsed.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)!=other.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))
        parsed.verify_directly_issued_by(parsed)
    except Exception:raise ReleaseError("Independent TEST report certificate denied") from None
    key_raw=private_read(key_path.parent,key_path.name,16384);tls=TlsServerPolicy(cert,key_path)
    def recheck():
        require(_config(rp,report_sha,"report_proof")==report and _config(sp,status_sha,"read_proof")==status
                and private_read(key_path.parent,key_path.name,16384)==key_raw)
    reader=Reader(profile_path,profile_sha,profile,public,marker,recheck)
    if require_ready:
        journal=reader.journal();require(journal["status"]=="available" and journal["current"] is not None and not journal["blocked"])
    return reader,SecretValue(proof_raw),tls,org,event,port

def serve(*args):
    with ReportsRelay(*prepare(*args)) as server:
        print(json.dumps({"profile":"test","status":"readonly-master-reports-relay",
                          "origin":f"https://127.0.0.1:{server.server_port}","org_id":server.org,"event_id":server.event,
                          "actual_deployment_authorized":False},sort_keys=True),flush=True)
        def stop(*_):raise KeyboardInterrupt
        signal.signal(signal.SIGTERM,stop)
        try:server.serve_forever(poll_interval=.1)
        except KeyboardInterrupt:pass
    return 0
