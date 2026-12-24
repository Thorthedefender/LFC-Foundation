"""Independent literal-loopback TEST store inventory relay; no operation authority."""
from datetime import datetime,timezone
from hashlib import sha256
from hmac import compare_digest
from http.server import HTTPServer
from ipaddress import IPv4Address
from pathlib import Path
from time import time
import json,re,signal

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.ecosystem.status_server import Handler as BaseHandler
from lfc_foundation.security import SecretValue,TlsServerPolicy
from bench_update.operator_status import _root
from bench_update.persistent_runtime import private_read
from bench_update.store_inventory_projection import read_snapshot
from bench_profile import load_profile,profile_digest
from owner_status_relay import _exact,HEX,TOKEN
from owner_wake_relay import _config
from owner_reports_relay import disjoint


def require(ok):
    if not ok:raise ReleaseError("Independent reviewed local TEST store inventory required")


class Reader:
    def __init__(self,path,pin,profile,key,marker,check):
        self.path,self.pin,self.profile,self.key,self.marker,self.check=path,pin,profile,key,marker,check
        self.host=profile.bench_root/"host";self.cache=profile.bench_root/"cache"

    def verify(self):
        self.check()
        require(profile_digest(self.path)==self.pin and _exact(self.profile.trusted,self.profile.trusted_sha,32)==self.key)
        require(private_read(self.host,"host-binding.json",4096)==self.marker)

    def snapshot(self):
        self.verify()
        result=read_snapshot(self.host,self.cache,self.key,self.profile.host_platform,self.profile.migration_sha,
                             recovery=getattr(self.profile,"recovery_sha",None))
        self.verify()
        return result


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
        try:result=self.server.reader.snapshot()
        except (OSError,ValueError,TypeError,RuntimeError,ReleaseError):return self.respond(503,{"code":"UNAVAILABLE"})
        return self.respond(200,{"contract_version":"1.0.0","profile":"test","org_id":self.server.org,"event_id":self.server.event,
                                 "host_binding_sha256":sha256(self.server.reader.marker).hexdigest(),
                                 "bench_profile_sha256":self.server.reader.pin,"inventory":result})
    def send_error(self,code,message=None,explain=None):self.respond(code,{"code":"REQUEST_DENIED"})


class StoreInventoryRelay(HTTPServer):
    def __init__(self,reader,secret,tls,org,event,port):
        require(type(reader) is Reader and type(secret) is SecretValue and TOKEN.fullmatch(secret.reveal_bytes())
                and type(tls) is TlsServerPolicy and tls.minimum_version=="1.3" and type(port) is int and 1<=port<=65535)
        self.reader,self.secret,self.org,self.event=reader,secret,org,event
        self.route=f"/internal/store-inventory/v1/orgs/{org}/events/{event}";self.context=tls.context()
        super().__init__(("127.0.0.1",port),Handler);self.authority=f"127.0.0.1:{self.server_port}"

    def get_request(self):
        connection,address=super().get_request()
        try:
            require(address[0]=="127.0.0.1");connection.settimeout(3)
            return self.context.wrap_socket(connection,server_side=True),address
        except BaseException:connection.close();raise
    def handle_error(self,*args):pass


def _cert_spki(raw):
    require(re.fullmatch(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?",raw))
    cert=x509.load_pem_x509_certificate(raw)
    require(cert.subject==cert.issuer and cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            and list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)==[x509.IPAddress(IPv4Address("127.0.0.1"))]
            and cert.not_valid_before_utc<=datetime.now(timezone.utc)<cert.not_valid_after_utc)
    cert.verify_directly_issued_by(cert)
    return cert,cert.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)


def prepare(profile_path,profile_sha,store_config,store_sha,cert_sha,key_path,status_config,status_sha,
            report_config,report_sha,host_sha,*,require_ready=True):
    profile_path=Path(profile_path).absolute();profile=load_profile(profile_path,expected_sha=profile_sha)
    public=_exact(profile.trusted,profile.trusted_sha,32);require(len(public)==32)
    store=_config(store_config,store_sha,"store_proof")
    status=_config(status_config,status_sha,"read_proof")
    report=_config(report_config,report_sha,"report_proof")
    sp,_,org,event,port,cert,cert_raw,proof,proof_raw=store
    root=_root(profile.bench_root);host=_root(root/"host")
    marker=_exact(host/"host-binding.json",host_sha,4096,private=True)
    configs=(store,status,report);dirs=[c[0].parent for c in configs]
    require(all((c[2],c[3])==(org,event) for c in configs)
            and len({c[4] for c in configs})==3 and len({c[8] for c in configs})==3
            and all(disjoint(d,root) for d in dirs)
            and all(disjoint(a,b) for i,a in enumerate(dirs) for b in dirs[i+1:]))
    key_path=Path(key_path).absolute()
    require(key_path.resolve(strict=True)==key_path and key_path.parent==sp.parent
            and len({p for c in configs for p in (c[0],c[5],c[7])}|{key_path,profile_path,profile.cert,profile.key,profile.trusted})==14)
    try:
        parsed=[_cert_spki(c[6]) for c in configs]
        require(len({x[1] for x in parsed})==3 and HEX.fullmatch(cert_sha)
                and sha256(parsed[0][0].public_bytes(Encoding.DER)).hexdigest()==cert_sha)
    except Exception:raise ReleaseError("Independent TEST store inventory certificate denied") from None
    key_raw=private_read(key_path.parent,key_path.name,16384);tls=TlsServerPolicy(cert,key_path)
    def recheck():
        require(_config(sp,store_sha,"store_proof")==store
                and _config(status[0],status_sha,"read_proof")==status
                and _config(report[0],report_sha,"report_proof")==report
                and private_read(key_path.parent,key_path.name,16384)==key_raw)
    reader=Reader(profile_path,profile_sha,profile,public,marker,recheck)
    if require_ready:require(reader.snapshot()["status"]=="available")
    return reader,SecretValue(proof_raw),tls,org,event,port


def serve(*args):
    with StoreInventoryRelay(*prepare(*args)) as server:
        print(json.dumps({"profile":"test","status":"readonly-master-store-inventory-relay",
                          "origin":f"https://127.0.0.1:{server.server_port}","org_id":server.org,"event_id":server.event,
                          "actual_deployment_authorized":False},sort_keys=True),flush=True)
        def stop(*_):raise KeyboardInterrupt
        signal.signal(signal.SIGTERM,stop)
        try:server.serve_forever(poll_interval=.1)
        except KeyboardInterrupt:pass
    return 0
