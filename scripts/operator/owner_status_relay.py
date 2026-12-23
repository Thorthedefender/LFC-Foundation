"""Separate literal-loopback read-only TEST host status relay for Master login.

It uses an existing private signed profile, never the ordinary session lock,
installer, watcher lifecycle, CI transport or native owner identity issuer.
"""
from hashlib import sha256
from http.server import HTTPServer
from ipaddress import IPv4Address
from pathlib import Path
from time import time
from datetime import datetime,timezone
import json,re,signal,stat

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.ecosystem.status import unavailable
from lfc_foundation.ecosystem.status_server import Handler as StatusHandler
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.security import SecretValue,TlsServerPolicy
from lfc_foundation.values import parse_id
from bench_update.operator_status import read_status,_root
from bench_update.persistent_runtime import private_read
from bench_profile import profile_digest,load_profile,_pairs

HEX=re.compile(r"[a-f0-9]{64}")
TOKEN=re.compile(rb"[A-Za-z0-9_-]{32,128}")
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


def require(condition):
    if not condition:raise ReleaseError("Explicit reviewed local TEST status relay required")


def _exact(path,expected,limit,*,private=False):
    path=Path(path).absolute()
    require(path.resolve(strict=True)==path and type(expected) is str and HEX.fullmatch(expected))
    raw=(private_read if private else read_artifact)(path.parent,path.name,limit)
    require(sha256(raw).hexdigest()==expected)
    return raw


class Reader:
    """Read the existing host journal under its update lock, never repair or select."""
    def __init__(self,profile_path,profile_sha,profile,key):
        self.profile_path,self.profile_sha,self.profile,self.key=profile_path,profile_sha,profile,key

    def report(self):
        try:
            require(profile_digest(self.profile_path)==self.profile_sha)
            require(_exact(self.profile.trusted,self.profile.trusted_sha,32)==self.key)
            return read_status(self.profile.bench_root/"host",self.profile.bench_root/"cache",
                               self.key,self.profile.host_platform)["journal"]
        except BlockingIOError:return unavailable("busy")
        except (OSError,ValueError,RuntimeError,ReleaseError):return unavailable("unavailable")


class Handler(StatusHandler):
    def do_GET(self):
        if (self.headers.get_all("Host")!=[self.server.authority] or
            any(self.headers.get(name) is not None for name in ("Origin","Forwarded","X-Forwarded-For","X-Forwarded-Host","Proxy-Authorization","Cookie"))):
            return self.respond(403,{"code":"DENIED"})
        try:self.server.recheck()
        except (OSError,ValueError,RuntimeError,ReleaseError):return self.respond(503,{"code":"UNAVAILABLE"})
        return super().do_GET()

    def send_error(self,code,message=None,explain=None):self.respond(code,{"code":"REQUEST_DENIED"})


class StatusRelay(HTTPServer):
    def __init__(self,reader,secret,tls,org,event,port,recheck):
        require(type(reader) is Reader and type(secret) is SecretValue and TOKEN.fullmatch(secret.reveal_bytes())
                and type(tls) is TlsServerPolicy and tls.minimum_version=="1.3" and type(port) is int and 1<=port<=65535)
        self.updater,self.secret,self.clock=reader,secret,time
        self.org,self.event=parse_id(org),parse_id(event)
        self.route=f"/internal/update-status/v1/orgs/{self.org}/events/{self.event}"
        self.context=tls.context();self.recheck=recheck
        super().__init__(("127.0.0.1",port),Handler)
        self.authority=f"127.0.0.1:{self.server_port}"

    def get_request(self):
        connection,address=super().get_request()
        try:
            require(IPv4Address(address[0])==IPv4Address("127.0.0.1"))
            connection.settimeout(3)
            return self.context.wrap_socket(connection,server_side=True),address
        except BaseException:connection.close();raise

    def handle_error(self,request,client_address):pass


def prepare(profile_path,profile_sha,config_path,config_sha,cert_sha,key_path,*,require_ready=True):
    profile_path=Path(profile_path).absolute()
    profile=load_profile(profile_path,expected_sha=profile_sha)
    public=_exact(profile.trusted,profile.trusted_sha,32)
    require(len(public)==32)
    config_path=Path(config_path).absolute()
    _root(config_path.parent)
    config_raw=_exact(config_path,config_sha,8192,private=True)
    config=json.loads(config_raw,object_pairs_hook=_pairs)
    require(type(config) is dict and set(config)=={"org_id","event_id","ca_file","origin","read_proof"})
    org,event=parse_id(config["org_id"]),parse_id(config["event_id"])
    require(type(config["origin"]) is str)
    matched=re.fullmatch(r"https://127\.0\.0\.1:([1-9][0-9]{0,4})",config["origin"])
    require(matched is not None and 1<=int(matched.group(1))<=65535)
    port=int(matched.group(1))
    require(all(type(config[name]) is str and NAME.fullmatch(config[name]) for name in ("ca_file","read_proof"))
            and config["ca_file"]!=config["read_proof"])
    cert=config_path.parent/config["ca_file"];proof_path=config_path.parent/config["read_proof"]
    key_path=Path(key_path).absolute()
    require(key_path.resolve(strict=True)==key_path and cert not in (profile.cert,profile.key,profile.trusted)
            and proof_path not in (profile.cert,profile.key,profile.trusted,profile_path)
            and key_path not in (profile.cert,profile.key,profile.trusted,cert,proof_path,config_path,profile_path))
    secret_bytes=private_read(proof_path.parent,proof_path.name,128)
    require(TOKEN.fullmatch(secret_bytes))
    cert_raw=read_artifact(cert.parent,cert.name,16384)
    try:
        parsed=x509.load_pem_x509_certificate(cert_raw)
        require(type(cert_sha) is str and sha256(parsed.public_bytes(Encoding.DER)).hexdigest()==cert_sha
                and parsed.subject==parsed.issuer and parsed.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                and list(parsed.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)==[x509.IPAddress(IPv4Address("127.0.0.1"))]
                and parsed.not_valid_before_utc<=datetime.now(timezone.utc)<parsed.not_valid_after_utc)
        parsed.verify_directly_issued_by(parsed)
    except Exception:raise ReleaseError("Independent private status certificate denied") from None
    key_raw=private_read(key_path.parent,key_path.name,16384)
    tls=TlsServerPolicy(cert,key_path)
    reader=Reader(profile_path,profile_sha,profile,public)
    # Verify an existing bound journal before even opening a listener.
    if require_ready:
        initial=reader.report()
        require(initial["status"]=="available" and initial["current"] is not None and not initial["blocked"])
    def recheck():
        require(_exact(config_path,config_sha,8192,private=True)==config_raw
                and private_read(proof_path.parent,proof_path.name,128)==secret_bytes
                and read_artifact(cert.parent,cert.name,16384)==cert_raw
                and private_read(key_path.parent,key_path.name,16384)==key_raw)
    return reader,SecretValue(secret_bytes),tls,org,event,port,recheck,config["origin"]


def serve(profile_path,profile_sha,config_path,config_sha,cert_sha,key_path):
    reader,secret,tls,org,event,port,recheck,origin=prepare(profile_path,profile_sha,config_path,config_sha,cert_sha,key_path)
    with StatusRelay(reader,secret,tls,org,event,port,recheck) as server:
        print(json.dumps({"profile":"test","status":"readonly-master-status-relay","origin":origin,
                          "org_id":org,"event_id":event,"actual_deployment_authorized":False},sort_keys=True),flush=True)
        def stop(_signum,_frame):raise KeyboardInterrupt
        signal.signal(signal.SIGTERM,stop)
        try:server.serve_forever(poll_interval=.1)
        except KeyboardInterrupt:pass
    return 0
