"""Actual ordinary Windows/Android Staff TEST relay and owning TLS."""
from contextlib import contextmanager,ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from http.server import HTTPServer
from http.client import HTTPSConnection
from types import SimpleNamespace
from hashlib import sha256
from subprocess import run
from time import monotonic
import json,ssl,sys

ROOT=Path(__file__).resolve().parents[1]
STAFF="6d81f43d742adba5e2be0f1b81be92aefc3da5a3e93061abc143dfb9dbd8f098"
HANDLE="test-native-staff-recovery";PASSWORD="Synthetic native Staff original 74!";NEW="Synthetic native Staff replacement 75!"
SEED=b"S"*32


@contextmanager
def fixture(candidate,artifact,enabled=True):
    assert sha256(artifact.read_bytes()).hexdigest()==STAFF
    sys.path[:0]=[str(artifact),str(ROOT/"scripts")]
    from staff_system.bootstrap import verified_foundation
    with verified_foundation(candidate),TemporaryDirectory(prefix="lfc-staff-native-recovery-") as tmp,ExitStack() as cleanup:
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.security import TlsServerPolicy,TlsClientPolicy,SecretValue
        from lfc_foundation.values import new_id
        from staff_system.domain import EventScope,StaffRepository,migrate
        from staff_system.identity.local_mfa import otp
        from staff_system.identity.local_recovery_server import NativeRecoveryProvider,NativeRecoveryServer
        from staff_system.identity.browser_local_server import BrowserCredentialProvider,BrowserCredentialServer
        from native_bench.local_staff_providers import _start
        from native_bench.account_gateway import make_gateway_certificate
        from native_bench.local_staff_gateway import LocalStaffGateway,LocalStaffHandler
        from native_bench.local_staff_recovery_gateway import NativeStaffRecovery,NativeStaffRecoveryHandlerMixin
        root=Path(tmp);staff=root/"staff";now=[30000];clock=lambda:now[0]
        def advance(seconds=30):now[0]+=seconds
        def code():return otp(SEED,now[0]//30)
        with LocalStore(StoreConfig(staff,"LFC-Staff-System","test")) as store:
            migrate(store);repo=StaffRepository(store)
            org,con,venue,event=[new_id() for _ in range(4)];scope=EventScope(org,event)
            repo.create_organization(org,"Synthetic org");repo.create_convention(org,con,"Synthetic convention")
            repo.create_venue(org,venue,"Synthetic venue")
            repo.create_edition(scope,con,venue,"Synthetic event","2027-01-01T00:00:00.000Z","2027-12-01T00:00:00.000Z")
            assert repo.transition(scope,0,"published")=="updated"
        cert,key=root/"cert.pem",root/"key.pem"
        run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),
            "-days","1","-subj","/CN=synthetic Staff native recovery","-addext","subjectAltName=IP:127.0.0.1",
            "-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600);tls=TlsServerPolicy(cert,key);client=TlsClientPolicy(ca_file=cert)
        def serve(server):
            cleanup.enter_context(server);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            cleanup.callback(lambda:(server.shutdown(),thread.join(3)));return f"https://127.0.0.1:{server.server_port}"
        wrap=SecretValue(b"W"*32)
        (credential,consoles,_),training=_start(staff,scope,tls,serve,wrap,clock,persistent=False)
        actor=training.enroll(HANDLE,SecretValue(PASSWORD.encode()),SecretValue(SEED),SecretValue(code().encode()),"volunteer")
        browser=serve(BrowserCredentialServer(BrowserCredentialProvider(staff,wrap,profile="test",clock=clock),tls,profile="test"))
        recovery=serve(NativeRecoveryServer(NativeRecoveryProvider(staff,wrap,profile="test",clock=clock),tls,profile="test")) if enabled else None
        pem,der,private,raw=make_gateway_certificate(root,"127.0.0.1")
        class Handler(NativeStaffRecoveryHandlerMixin,LocalStaffHandler):pass
        class Server(HTTPServer):
            def active(self):return monotonic()<self.deadline
            def handle_error(self,*args):pass
        gateway=Server(("127.0.0.1",0),Handler)
        gateway.binding=SimpleNamespace(allowed_clients=("127.0.0.1",));gateway.deadline=monotonic()+900
        gateway.authority=f"127.0.0.1:{gateway.server_port}";gateway.lanes={};gateway.dispatch=None
        gateway.socket=TlsServerPolicy(pem,private).context().wrap_socket(gateway.socket,server_side=True)
        account=LocalStaffGateway(org,event,credential,consoles,client,clock,lambda:int(gateway.deadline-monotonic()))
        gateway.local_staff=account
        if enabled:
            wrong=root/artifact.name;wrong.write_bytes(b"not reviewed")
            try:NativeStaffRecovery(account,int(recovery.rsplit(":",1)[1]),wrong);raise AssertionError("Wrong artifact accepted")
            except ValueError:pass
            gateway.native_staff_recovery=NativeStaffRecovery(account,int(recovery.rsplit(":",1)[1]),artifact)
        cleanup.callback(account.close);serve(gateway)
        yield SimpleNamespace(origin="https://"+gateway.authority,pin=sha256(raw).hexdigest(),ca=pem,upstream_ca=cert,
            browser=browser,store=staff,account=account,server=gateway,advance=advance,otp=code,actor=actor,org=org,event=event)


def exercise(candidate,artifact,enabled):
    with fixture(candidate,artifact,enabled) as s:
        from lfc_foundation.values import encode_canonical
        from native_bench.local_staff_recovery_gateway import PREFIXES as REC,CONTRACT
        from native_bench.local_staff_gateway import PREFIXES as BASE
        context=ssl.create_default_context(cafile=str(s.ca));upstream=ssl.create_default_context(cafile=str(s.upstream_ca))
        from urllib.parse import urlsplit
        port=urlsplit(s.origin).port
        def req(path,body=None,token=None,*,headers=None,p=port,ctx=context):
            h={} if body is None else {"Content-Type":"application/json"}
            h.update(headers or {})
            if token is not None:h["Authorization"]="Bearer "+token
            c=HTTPSConnection("127.0.0.1",p,context=ctx,timeout=10)
            try:
                c.request("GET" if body is None else "POST",path,None if body is None else encode_canonical(body),headers=h)
                r=c.getresponse();assert r.getheader("Cache-Control")=="no-store";return r.status,json.loads(r.read())
            finally:c.close()
        w,a="windows-staff","android-staff"
        def login(client,password=PASSWORD):return req(BASE[client]+"login",{"handle":HANDLE,"password":password,"otp":s.otp()})
        def issue(client,bearer):return req(REC[client]+"issue",{"current_password":PASSWORD,"otp":s.otp()},bearer)
        s.advance();status,win=login(w);assert status==200 and win["actor_id"]==s.actor
        tw=win["access_token"];s.advance();status,mobile=login(a);assert status==200;ta=mobile["access_token"]
        if not enabled:
            assert req(REC[w]+"status")[0]==404 and issue(a,ta)[0]==404
            assert req(BASE[w]+"account",{},tw)[0]==200
            return
        s.advance();status,web=req("/local-staff-browser/v1/login",{"handle":HANDLE,"password":PASSWORD,"otp":s.otp()},
                        p=urlsplit(s.browser).port,ctx=upstream);assert status==200;tb=web["access_token"]
        s.advance();status,view=req(REC[w]+"status")
        assert status==200 and view["contract_sha256"]==CONTRACT and view["scope"]=={"org":s.org,"event":s.event} and not view["mfa_reset"]
        assert issue(w,ta)[0]==403
        assert issue(w,tb)[0]==403
        assert req(REC[w]+"issue",{"current_password":PASSWORD,"otp":s.otp()},tw,headers={"Origin":"https://wrong.invalid"})[0]==403
        try:s.server.native_staff_recovery.dispatch("127.0.0.2",w,"issue",{"current_password":PASSWORD,"otp":s.otp()},tw);raise AssertionError("Wrong peer accepted")
        except ValueError:pass
        status,one=issue(w,tw);assert status==200
        s.advance();status,two=issue(a,ta);assert status==200 and one["recovery_code"]!=two["recovery_code"]
        s.advance();body={"handle":HANDLE,"recovery_code":two["recovery_code"],"new_password":NEW,"otp":s.otp()}
        assert req(REC[w]+"recover",body)[0]==403
        assert req(REC[a]+"recover",{**body,"recovery_code":one["recovery_code"]})[0]==403
        assert req(REC[a]+"recover",body,ta)[0]==403
        assert req(REC[a]+"recover",{**body,"otp":"000000" if s.otp()!="000000" else "111111"})[0]==403
        assert req(REC[a]+"recover",body)==(200,{"state":"password-recovered","login_required":True})
        assert req(REC[a]+"recover",body)[0]==403
        assert req(BASE[w]+"account",{},tw)[0]==403 and req(BASE[a]+"account",{},ta)[0]==403
        assert req("/local-staff-browser/v1/account",{},tb,p=urlsplit(s.browser).port,ctx=upstream)[0]==403
        s.advance();assert login(w,PASSWORD)[0]==403
        status,fresh=login(w,NEW);assert status==200 and fresh["actor_id"]==s.actor and fresh["role"]=="volunteer"
        assert two["recovery_code"].encode() not in (s.store/"staff.sqlite3").read_bytes()


if __name__=="__main__":
    candidate,artifact=map(lambda p:Path(p).resolve(),sys.argv[1:3])
    if len(sys.argv)==3:
        for enabled in ("disabled","enabled"):
            run([sys.executable,str(Path(__file__).resolve()),str(candidate),str(artifact),enabled],check=True,timeout=120)
        print("PASS exact Staff38 native recovery TLS, separate Windows/Android client, retained MFA, default/peer/role scope denial, code replacement/replay, all-session revocation and existing actor/role.")
    else:exercise(candidate,artifact,sys.argv[3]=="enabled")
