"""Exact local Reg32 TLS recovery relay; optional external native portable probe.

Disposable new TEST store only. No journal/selected migration/activation.
"""
from contextlib import contextmanager,ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from http.server import HTTPServer
from http.client import HTTPSConnection
from types import SimpleNamespace
from hashlib import sha256
from subprocess import run
from time import time,monotonic
import json,ssl,sys

ROOT=Path(__file__).resolve().parents[1]
REG={
    "lfc-reg-system-0.1.0-dev.32.pyz":"6f451cda7ddc2c3dfdecc7940c1bb9b2b944cf0185ff15d214656fef744c9ab0",
    "lfc-reg-system-0.1.0-dev.33.pyz":"6f5046944b8f0b03282319618c74092c641c57fd52c471688fd85f05eb46d862",
}


@contextmanager
def fixture(candidate,artifact,enabled=True):
    assert sha256(artifact.read_bytes()).hexdigest()==REG[artifact.name]
    sys.path[:0]=[str(artifact),str(ROOT/"scripts")]
    from reg_system.bootstrap import verified_foundation
    with verified_foundation(candidate),TemporaryDirectory(prefix="lfc-native-recovery-") as tmp,ExitStack() as cleanup:
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.security import TlsServerPolicy,TlsClientPolicy
        from lfc_foundation.values import new_id
        from reg_system.domain import migrate
        from reg_system.identity.local_credentials import LocalAttendeeCredentials,OwningStoreIntrospector
        from reg_system.identity.local_server import LocalCredentialProvider,LocalCredentialServer
        from reg_system.identity.local_recovery_server import LocalRecoveryProvider
        from reg_system.webapi import RegistrationProvider,RegistrationServer
        from native_bench.account_gateway import make_gateway_certificate
        from native_bench.local_attendee_gateway import LocalAttendeeGateway,LocalAttendeeHandler
        from native_bench.local_attendee_recovery_gateway import NativeAttendeeRecovery,NativeRecoveryHandlerMixin
        root=Path(tmp);reg=root/"reg";config=StoreConfig(reg,"LFC-Reg-System","test")
        clock=lambda:int(time());org,event=new_id(),new_id()
        with LocalStore(config) as store:
            migrate(store)
            with store.transaction() as db:
                db.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",(event,org,"Synthetic event",
                    "2027-01-01T00:00:00.000Z","2027-12-01T00:00:00.000Z","published",1,"1.0.0","2026-12-23T07:00:00.000Z"))
            trust=LocalAttendeeCredentials(store,clock=clock).trust("android-attendee")
        cert,key=root/"cert.pem",root/"key.pem"
        run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),
             "-days","1","-subj","/CN=synthetic native recovery","-addext","subjectAltName=IP:127.0.0.1",
             "-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600);tls=TlsServerPolicy(cert,key);client=TlsClientPolicy(ca_file=cert)
        def serve(server):
            cleanup.enter_context(server);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            cleanup.callback(lambda:(server.shutdown(),thread.join(3)));return server.server_port
        credential=LocalCredentialProvider(reg,profile="test",clock=clock)
        recovery=LocalRecoveryProvider(reg,profile="test",clock=clock) if enabled else None
        cport=serve(LocalCredentialServer(credential,tls,profile="test",recovery=recovery))
        # Recovery has no event authority; actual scoped Registration onboarding
        # and session allocation still use the existing owning provider.
        rport=serve(RegistrationServer(RegistrationProvider(reg,trust,
            OwningStoreIntrospector(reg,"android-attendee",clock=clock),None,profile="test",clock=clock,
            client="android-attendee"),tls,profile="test"))
        pem,der,private,raw=make_gateway_certificate(root,"127.0.0.1")
        class Handler(NativeRecoveryHandlerMixin,LocalAttendeeHandler):pass
        class Server(HTTPServer):
            def active(self):return monotonic()<self.deadline
            def handle_error(self,*args):pass
        gateway=Server(("127.0.0.1",0),Handler)
        gateway.binding=SimpleNamespace(allowed_clients=("127.0.0.1",));gateway.deadline=monotonic()+900
        gateway.authority=f"127.0.0.1:{gateway.server_port}";gateway.lanes={};gateway.dispatch=None
        gateway.socket=TlsServerPolicy(pem,private).context().wrap_socket(gateway.socket,server_side=True)
        account=LocalAttendeeGateway(org,event,cport,rport,client,clock,"0"*64,
                                    lambda:int(gateway.deadline-monotonic()))
        gateway.local_attendee=account
        if enabled:
            invalid=root/artifact.name;invalid.write_bytes(b"not the reviewed artifact")
            try:NativeAttendeeRecovery(account,invalid);raise AssertionError("Unreviewed artifact")
            except ValueError:pass
            gateway.native_attendee_recovery=NativeAttendeeRecovery(account,artifact)
        cleanup.callback(account.close);serve(gateway)
        yield SimpleNamespace(origin="https://"+gateway.authority,pin=sha256(raw).hexdigest(),ca=pem,
            upstream_ca=cert,credential_port=cport,store=reg,account=account,server=gateway,org=org,event=event)


def exercise(candidate,artifact,enabled):
    with fixture(candidate,artifact,enabled) as state:
        from lfc_foundation.values import encode_canonical
        from native_bench.local_attendee_recovery_gateway import PREFIX,CONTRACT
        from native_bench.local_attendee_gateway import PREFIX as BASE
        context=ssl.create_default_context(cafile=str(state.ca))
        upstream=ssl.create_default_context(cafile=str(state.upstream_ca))
        from urllib.parse import urlsplit
        port=urlsplit(state.origin).port
        def request(path,body=None,token=None,*,headers=None,p=port,ctx=context):
            h={} if body is None else {"Content-Type":"application/json"}
            h.update(headers or {})
            if token is not None:h["Authorization"]="Bearer "+token
            conn=HTTPSConnection("127.0.0.1",p,context=ctx,timeout=8)
            try:
                conn.request("GET" if body is None else "POST",path,None if body is None else encode_canonical(body),headers=h)
                r=conn.getresponse();assert r.getheader("Cache-Control")=="no-store"
                return r.status,json.loads(r.read())
            finally:conn.close()
        old="Synthetic native recovery passphrase 01!";new="Synthetic native recovery passphrase 02!"
        handle="test-native-recovery"
        assert request(BASE+"create",{"handle":handle,"password":old})==(201,{"state":"created"})
        _,login=request(BASE+"login",{"handle":handle,"password":old})
        token=login["access_token"];actor=login["actor_id"]
        if not enabled:
            assert request(PREFIX+"status")[0]==404
            assert request(PREFIX+"issue",{"current_password":old},token)[0]==404
            assert request(BASE+"account",{},token)[0]==200
            return
        code,status=request(PREFIX+"status")
        assert code==200 and status["contract_sha256"]==CONTRACT and status["scope"]=={"org":state.org,"event":state.event}
        assert request(PREFIX+"issue",{"current_password":old})[0]==403
        assert request(PREFIX+"issue",{"current_password":old,"client":"website-attendee"},token)[0]==403
        assert request(PREFIX+"issue",{"current_password":old},token,headers={"Origin":"https://wrong.invalid"})[0]==403
        try:state.server.native_attendee_recovery.dispatch("127.0.0.2","issue",{"current_password":old},token);raise AssertionError("Wrong peer")
        except ValueError:pass
        assert request(PREFIX+"status",headers={"Authorization":"Bearer "+token})[0]==403
        assert request(PREFIX+"status?query=1")[0]==404
        assert request(PREFIX+"unknown",{"current_password":old},token)[0]==404
        assert request(PREFIX+"issue",{"current_password":old},token,headers={"Host":"wrong.invalid"})[0]==403
        assert request(PREFIX+"issue",{"current_password":"Incorrect synthetic password 11!"},token)[0]==403
        code,first=request(PREFIX+"issue",{"current_password":old},token);assert code==200
        code,second=request(PREFIX+"issue",{"current_password":old},token);assert code==200
        assert first["recovery_code"]!=second["recovery_code"]
        _,browser=request("/local-attendee/v1/login",{"handle":handle,"password":old,"client":"website-attendee"},
                          p=state.credential_port,ctx=upstream)
        body={"handle":handle,"recovery_code":second["recovery_code"],"new_password":new}
        assert request(PREFIX+"recover",{**body,"recovery_code":first["recovery_code"]})[0]==403
        assert request(PREFIX+"recover",body,token)[0]==403
        assert request(PREFIX+"recover",{**body,"client":"website-attendee"})[0]==403
        assert request(PREFIX+"recover",body)==(200,{"state":"password-recovered","login_required":True})
        assert request(PREFIX+"recover",body)[0]==403
        assert request(BASE+"account",{},token)[0]==403
        assert request("/local-attendee/v1/account",{"client":"website-attendee"},browser["access_token"],p=state.credential_port,ctx=upstream)[0]==403
        assert request(BASE+"login",{"handle":handle,"password":old})[0]==403
        code,again=request(BASE+"login",{"handle":handle,"password":new})
        assert code==200 and again["actor_id"]==actor
        assert second["recovery_code"].encode() not in (state.store/"reg.sqlite3").read_bytes()


if __name__=="__main__":
    candidate,artifact=map(lambda v:Path(v).resolve(),sys.argv[1:3])
    if len(sys.argv)==3:
        for enabled in ("disabled","enabled"):
            run([sys.executable,str(Path(__file__).resolve()),str(candidate),str(artifact),enabled],check=True,timeout=120)
        print("PASS exact Reg32/33 TLS native recovery opt-in, default deny, peer/client/framing, replacement, replay, cross-browser revocation and actor continuity.")
    else:
        assert sys.argv[3] in ("enabled","disabled")
        exercise(candidate,artifact,sys.argv[3]=="enabled")
