"""Verify exact upstream proof distribution without exposing provider credentials."""
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from subprocess import run
from http.server import HTTPServer,BaseHTTPRequestHandler
import unittest

from lfc_foundation.connector import AccountPairing,AccountLink,AccountProviderDispatch,ProviderCredential,ProviderTarget
from lfc_foundation.config import Config
from lfc_foundation.ecosystem.lan_routes import BenchLane
from lfc_foundation.identity import IdentityValidator,IdentityError,SubjectBinding,SyntheticAuthority,TrustPolicy
from lfc_foundation.security import SecretValue,TlsClientPolicy,TlsServerPolicy
from lfc_foundation.values import new_id

TEST=Config(profile="test")

class Directory:
    def __init__(self,sub,actor):self.sub,self.actor=sub,actor
    def resolve(self,iss,sub):return SubjectBinding(self.actor,"staff",True) if self.sub==sub else None

class Upstream(HTTPServer):
    def __init__(self,tls):
        self.context=tls.context();self.calls=[]
        super().__init__(("127.0.0.1",0),Handler)
    def get_request(self):
        sock,peer=super().get_request()
        return self.context.wrap_socket(sock,server_side=True),peer

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_POST(self):
        self.server.calls.append((self.path,self.headers.get("Authorization"),self.headers.get("X-LFC-Reg-Proof")))
        self.rfile.read(int(self.headers["Content-Length"]))
        data=b'{"state":"synthetic"}'
        self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(data)));self.end_headers();self.wfile.write(data)

class DispatchTests(unittest.TestCase):
    def setUp(self):
        self.temp=TemporaryDirectory();root=Path(self.temp.name)
        cert,key=root/"ca.pem",root/"key.pem"
        run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),"-out",str(cert),
             "-days","1","-subj","/CN=LFC dispatch test","-addext","subjectAltName=IP:127.0.0.1"],check=True,capture_output=True)
        key.chmod(0o600);self.up=Upstream(TlsServerPolicy(cert,key));self.thread=Thread(target=self.up.serve_forever,daemon=True);self.thread.start()
        self.org,self.event,self.actor,self.subject=[new_id() for _ in range(4)]
        ci="https://connector.synthetic.invalid"
        self.account=AccountPairing(TEST,"windows-staff",ci,"lfc-connector-win","staff",Directory(self.subject,self.actor),staff_acr="urn:test:mfa")
        self.token=self.account.exchange(self.account.create_local_code(self.subject).code).token
        def credential(aud,actor):
            issuer=TrustPolicy("https://provider.synthetic.invalid",aud,"staff",staff_acr="urn:test:mfa")
            authority=SyntheticAuthority(TEST,issuer)
            subject=new_id();token=authority.issue(subject).access
            return ProviderCredential(SecretValue(token.encode()),IdentityValidator(issuer,authority,Directory(subject,actor))),token
        self.primary,self.primary_raw=credential("lfc-staff-api",self.actor)
        self.reg,self.reg_raw=credential("lfc-reg-api",self.actor)
        self.wrong,_=credential("lfc-reg-api",new_id())
        self.targets=[ProviderTarget(BenchLane("windows-staff",self.org,self.event),self.up.server_port,TlsClientPolicy(ca_file=cert))]
        self.prefix=f"/staff/v1/orgs/{self.org}/events/{self.event}/console/"

    def tearDown(self):
        self.up.shutdown();self.thread.join(3);self.up.server_close();self.temp.cleanup()

    def dispatcher(self,reg):
        return AccountProviderDispatch(TEST,[self.account],self.targets,[AccountLink("windows-staff",self.actor,self.primary,reg)])

    def test_single_and_paired_proofs_never_forward_gateway_credential(self):
        d=self.dispatcher(self.reg)
        self.assertEqual(d.call("windows-staff",self.token,"windows-staff","POST",self.prefix+"session-info",b"{}").status,200)
        self.assertEqual(d.call("windows-staff",self.token,"windows-staff","POST",self.prefix+"desk",b"{}").status,200)
        self.assertEqual(self.up.calls,[(self.prefix+"session-info","Bearer "+self.primary_raw,None),
            (self.prefix+"desk","Bearer "+self.primary_raw,self.reg_raw)])
        self.assertNotIn(self.token,str(self.up.calls))

    def test_mismatched_or_missing_registration_actor_denied_before_upstream(self):
        for reg in (None,self.wrong):
            d=self.dispatcher(reg)
            with self.assertRaises(IdentityError):
                d.call("windows-staff",self.token,"windows-staff","POST",self.prefix+"desk",b"{}")
        self.assertFalse(self.up.calls)

    def test_department_and_role_routes_use_only_staff_proof(self):
        # Even with an invalid linked Reg actor, only the owning Staff proof
        # is needed. The upstream must never see the Reg credential.
        for reg in (None,self.wrong,self.reg):
            d=self.dispatcher(reg)
            for command in ("hr-department-roster","hr-department-preview","hr-department-confirm","hr-role-roster","hr-role-preview","hr-role-request","hr-role-review","hr-role-approve","hr-role-commit"):
                path=self.prefix+command
                self.assertEqual(d.call("windows-staff",self.token,"windows-staff","POST",path,b"{}").status,200)
                self.assertEqual(self.up.calls[-1],(path,"Bearer "+self.primary_raw,None))
                with self.assertRaises(IdentityError):
                    d.call("windows-staff",self.token,"windows-staff","POST",path+"-unknown",b"{}")
                with self.assertRaises(IdentityError):
                    d.call("windows-staff",self.token,"windows-staff","GET",path,None)
        self.assertEqual(len(self.up.calls),27)
