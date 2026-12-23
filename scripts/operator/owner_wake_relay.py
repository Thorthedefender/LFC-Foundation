"""Independent literal-loopback TEST wake relay; queue only, never activate."""
from datetime import datetime,timezone
from hashlib import sha256
from http.server import HTTPServer
from ipaddress import IPv4Address
from pathlib import Path
from time import time
import json,re,signal

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST,ReleaseError
from lfc_foundation.ecosystem.wake_server import Handler as WakeHandler,TestWakeControl
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.security import SecretValue,TlsServerPolicy
from lfc_foundation.values import parse_id
from bench_update.local_bootstrap import require_no_local_bootstrap
from bench_update.operator_status import _binding,_ExistingJournal,_locked,_root
from bench_update.persistent_runtime import private_read
from bench_update.wake_mailbox import WakeMailbox
from bench_profile import load_profile,profile_digest,_pairs
from owner_status_relay import _exact,TOKEN,NAME


def require(condition):
    if not condition:raise ReleaseError("Explicit reviewed local TEST wake relay required")


def _config(path,digest,proof_name):
    path=Path(path).absolute();_root(path.parent)
    raw=_exact(path,digest,8192,private=True)
    data=json.loads(raw,object_pairs_hook=_pairs)
    require(type(data) is dict and set(data)=={"org_id","event_id","ca_file","origin",proof_name})
    org,event=parse_id(data["org_id"]),parse_id(data["event_id"])
    require(type(data["origin"]) is str)
    match=re.fullmatch(r"https://127\.0\.0\.1:([1-9][0-9]{0,4})",data["origin"])
    require(match is not None and 1<=int(match.group(1))<=65535)
    require(all(type(data[x]) is str and NAME.fullmatch(data[x]) for x in ("ca_file",proof_name))
            and data["ca_file"]!=data[proof_name])
    cert,proof=path.parent/data["ca_file"],path.parent/data[proof_name]
    cert_raw=read_artifact(cert.parent,cert.name,16384)
    proof_raw=private_read(proof.parent,proof.name,128);require(TOKEN.fullmatch(proof_raw))
    return path,raw,org,event,int(match.group(1)),cert,cert_raw,proof,proof_raw


class Control(TestWakeControl):
    def __init__(self,profile_path,profile_sha,profile,key,recheck):
        self.profile_path,self.profile_sha,self.profile,self.key,self.recheck=profile_path,profile_sha,profile,key,recheck
        self.host=profile.bench_root/"host";self.cache=profile.bench_root/"cache"
    def _current(self):
        self.recheck()
        require(profile_digest(self.profile_path)==self.profile_sha)
        require(_exact(self.profile.trusted,self.profile.trusted_sha,32)==self.key)
        require_no_local_bootstrap(self.host)
        _binding(self.host,self.cache,self.key,self.profile.host_platform)
        journal=_ExistingJournal(self.host,self.key,self.profile.host_platform,time);state=journal.state()
        require(state["current"] is not None and state["pending"] is None and not state["blocked"])
        release,data=journal._existing(state["current"])
        return {"manifest_sha256":sha256(read_artifact(release,"manifest.json",MAX_MANIFEST)).hexdigest(),
                "sequence":data["sequence"],"release_id":data["release_id"]}
    def review(self):
        with _locked(self.host/"update.lock"):return self._current()
    def queue(self,request_id,expected_manifest_sha256):
        with _locked(self.host/"update.lock"):
            require(self._current()["manifest_sha256"]==expected_manifest_sha256)
            # Queue only. Existing watcher still owns ordinary CI and update gates.
            return WakeMailbox(self.host).queue(request_id,expected_manifest_sha256)


class Handler(WakeHandler):
    def authorized(self,path):
        if (self.client_address[0]!="127.0.0.1" or any(name.lower().startswith("x-forwarded-") for name in self.headers.keys())
                or self.headers.get("Referer") is not None):return False
        try:self.server.recheck()
        except Exception:return False
        return super().authorized(path)
    def send_error(self,code,message=None,explain=None):
        self.respond(code,{"code":"REQUEST_DENIED"})


class WakeRelay(HTTPServer):
    def __init__(self,control,secret,tls,org,event,port,recheck):
        require(type(control) is Control and type(secret) is SecretValue and TOKEN.fullmatch(secret.reveal_bytes())
                and type(tls) is TlsServerPolicy and tls.minimum_version=="1.3" and type(port) is int and 1<=port<=65535)
        self.control,self.secret,self.clock=control,secret,time
        self.org,self.event=parse_id(org),parse_id(event)
        self.route=f"/internal/bench-check/v1/orgs/{self.org}/events/{self.event}"
        self.context=tls.context();self.recheck=recheck
        super().__init__(("127.0.0.1",port),Handler)
    def get_request(self):
        connection,address=super().get_request()
        try:
            require(address[0]=="127.0.0.1");connection.settimeout(3)
            return self.context.wrap_socket(connection,server_side=True),address
        except BaseException:connection.close();raise
    def handle_error(self,request,client_address):pass


def prepare(profile_path,profile_sha,wake_config,wake_sha,cert_sha,key_path,status_config,status_sha,*,require_ready=True):
    profile_path=Path(profile_path).absolute();profile=load_profile(profile_path,expected_sha=profile_sha)
    public=_exact(profile.trusted,profile.trusted_sha,32);require(len(public)==32)
    require(profile.ci_policy is not None and profile.ci_sha is not None)
    policy_bytes=_exact(profile.ci_policy,profile.ci_sha,MAX_MANIFEST,private=True)
    wake=_config(wake_config,wake_sha,"wake_proof");status=_config(status_config,status_sha,"read_proof")
    wp,wr,org,event,port,cert,cert_raw,proof,proof_raw=wake
    sp,sr,sorg,sevent,sport,scert,scert_raw,sproof,sproof_raw=status
    require((org,event)==(sorg,sevent) and port!=sport and wp!=sp and cert!=scert and cert_raw!=scert_raw
            and proof!=sproof and proof_raw!=sproof_raw and cert not in (profile.cert,profile.key,profile.trusted)
            and proof not in (profile.cert,profile.key,profile.trusted,profile_path))
    key_path=Path(key_path).absolute()
    require(key_path.resolve(strict=True)==key_path and key_path not in (profile.cert,profile.key,profile.trusted,
             cert,scert,proof,sproof,wp,sp,profile_path))
    try:
        parsed=x509.load_pem_x509_certificate(cert_raw)
        require(type(cert_sha) is str and sha256(parsed.public_bytes(Encoding.DER)).hexdigest()==cert_sha
                and parsed.subject==parsed.issuer and parsed.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                and list(parsed.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)==[x509.IPAddress(IPv4Address("127.0.0.1"))]
                and parsed.not_valid_before_utc<=datetime.now(timezone.utc)<parsed.not_valid_after_utc)
        other=x509.load_pem_x509_certificate(scert_raw)
        require(parsed.public_bytes(Encoding.DER)!=other.public_bytes(Encoding.DER) and
                parsed.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)!=
                other.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))
        parsed.verify_directly_issued_by(parsed)
    except Exception:raise ReleaseError("Independent TEST wake certificate denied") from None
    key_raw=private_read(key_path.parent,key_path.name,16384)
    tls=TlsServerPolicy(cert,key_path)
    def recheck():
        require(_config(wp,wake_sha,"wake_proof")==wake and _config(sp,status_sha,"read_proof")==status
                and private_read(key_path.parent,key_path.name,16384)==key_raw
                and _exact(profile.ci_policy,profile.ci_sha,MAX_MANIFEST,private=True)==policy_bytes)
    control=Control(profile_path,profile_sha,profile,public,recheck)
    if require_ready:control.review()
    return control,SecretValue(proof_raw),tls,org,event,port,recheck


def serve(profile_path,profile_sha,wake_config,wake_sha,cert_sha,key_path,status_config,status_sha):
    with WakeRelay(*prepare(profile_path,profile_sha,wake_config,wake_sha,cert_sha,key_path,status_config,status_sha)) as server:
        print(json.dumps({"profile":"test","status":"private-master-wake-relay",
                          "origin":f"https://127.0.0.1:{server.server_port}","org_id":server.org,"event_id":server.event,
                          "actual_deployment_authorized":False,"github_actions_authorized":False},sort_keys=True),flush=True)
        def stop(_signum,_frame):raise KeyboardInterrupt
        signal.signal(signal.SIGTERM,stop)
        try:server.serve_forever(poll_interval=.1)
        except KeyboardInterrupt:pass
    return 0
