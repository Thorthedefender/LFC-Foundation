"""Actual independent Staff/Reg reviewed artifacts through one account HTTPS origin."""
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
from threading import Thread
from time import time
import http.client,json,sys,os

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"src"))
from lfc_foundation.config import Config
from lfc_foundation.connector import (AccountPairing,LocalConnector,AccountProviderDispatch,AccountLink,ProviderCredential,ProviderTarget)
from lfc_foundation.ecosystem.lan_routes import BenchLane
from lfc_foundation.identity import IdentityValidator,TrustPolicy,SubjectBinding,SyntheticAuthority
from lfc_foundation.permissions import Grant
from lfc_foundation.security import SecretValue,TlsClientPolicy,TlsServerPolicy
from lfc_foundation.data import LocalStore,StoreConfig
from lfc_foundation.values import new_id,encode_canonical,format_timestamp
from datetime import datetime,timezone
from native_bench.round2_cohort import PROVIDERS as ROUND2_PROVIDERS
from native_bench.identity_cohort import PROVIDERS as IDENTITY_PROVIDERS
from native_bench.attendance_cohort import PROVIDERS as ATTENDANCE_PROVIDERS
from native_bench.wake_cohort import PROVIDERS as WAKE_PROVIDERS
from native_bench.department_cohort import PROVIDERS as DEPARTMENT_PROVIDERS
from native_bench.role_cohort import PROVIDERS as ROLE_PROVIDERS
from native_bench.pairing_cohort import PROVIDERS as PAIRING_PROVIDERS

STAFF_SHA="af23e8cd5dd9e45fb7daffb503c86e2bd55618427701b3b048e8988e3fe71abb"
REG_SHA="6de9cac8d8c28f7bb42d3f1a2ea5f48f19fe0ddda49ebf0af91d0c1ad99ed08b"
CURRENT_STAFF="0daaa0a75f244d82ba0ea52dadb724f265783fd503d97b5ab4174f9ca3b9c394"
CURRENT_REG="89d863b0a98a5085cebd114c2ba5f95faf765045cf39dcdf6701ff8b8af7112e"


class Directory:
    def __init__(self,issuer,subject,actor,realm):
        self.issuer,self.subject,self.actor,self.realm=issuer,subject,actor,realm
        self.active=True
    def resolve(self,issuer,subject):
        if (issuer,subject)==(self.issuer,self.subject):return SubjectBinding(self.actor,self.realm,self.active)
        return None


def main(staff,reg,android_jar=None,android_probe=None,windows_probe=None,*,manual=False,qr=False):
    cohort=(sha256(staff.read_bytes()).hexdigest(),sha256(reg.read_bytes()).hexdigest())
    known={(STAFF_SHA,REG_SHA):"Staff22/Reg20",(CURRENT_STAFF,CURRENT_REG):"Staff23/Reg21",
           (ROUND2_PROVIDERS["staff"],ROUND2_PROVIDERS["reg"]):"Staff25/Reg22",
           (IDENTITY_PROVIDERS["staff"],IDENTITY_PROVIDERS["reg"]):"Staff26/Reg23",
           (ATTENDANCE_PROVIDERS["staff"],ATTENDANCE_PROVIDERS["reg"]):"Staff28/Reg24",
           (WAKE_PROVIDERS["staff"],WAKE_PROVIDERS["reg"]):"Staff29/Reg25",
           (DEPARTMENT_PROVIDERS["staff"],DEPARTMENT_PROVIDERS["reg"]):"Staff31/Reg26",
           (ROLE_PROVIDERS["staff"],ROLE_PROVIDERS["reg"]):"Staff32/Reg27",
           (PAIRING_PROVIDERS["staff"],PAIRING_PROVIDERS["reg"]):"Staff33/Reg28"}
    if cohort not in known:raise ValueError("Unreviewed provider cohort")
    cohort_name=known[cohort]
    sys.path.insert(0,str(staff));sys.path.insert(0,str(reg))
    from staff_system.domain import StaffRepository,EventScope as StaffScope,migrate as staff_migrate
    from staff_system.identity import seed_test_operator
    from staff_system.identity.directory import ADMIN_ACTIONS
    from staff_system.integration import EventReferenceProvider,ServiceDirectory,ReferenceServer
    from staff_system.console import ConsoleProvider,ConsoleServer
    from staff_system.logistics.provider import LogisticsProvider
    from staff_system.logistics.server import LogisticsServer
    from reg_system.domain import RegRepository,EventScope,migrate as reg_migrate
    from reg_system.integration import StaffEventClient
    from reg_system.identity import AttendeeAuthority
    from reg_system.identity.session import ANDROID_AUDIENCE,ANDROID_CLIENT
    from reg_system.webapi import RegistrationProvider,RegistrationServer
    from reg_system.badges.credential import BadgeCredential
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    config=Config(profile="test")
    now=[int(time())]
    with TemporaryDirectory(prefix="lfc-single-origin-actual-") as temp,ExitStack() as cleanup:
        root=Path(temp);cert,key=root/"ca.pem",root/"key.pem"
        run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),"-out",str(cert),"-days","1",
             "-subj","/CN=LFC account connector actual test","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True)
        key.chmod(0o600);tls=TlsServerPolicy(cert,key);client_tls=TlsClientPolicy(ca_file=cert)
        def start(server):
            cleanup.enter_context(server);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            def close():server.shutdown();thread.join(3)
            cleanup.callback(close);return server.server_port
        org,con,venue,event,staff_subject,staff_actor,att_subject,ref_sub,ref_actor=[new_id() for _ in range(9)]
        staffroot,regroot=root/"staff",root/"reg"
        scope=EventScope(org,event);sscope=StaffScope(org,event)
        staff_issuer="https://staff.synthetic.invalid"
        staff_trust=TrustPolicy(staff_issuer,"lfc-staff-android-api","staff",staff_acr="urn:lfc:test:mfa",max_access_seconds=1800)
        staff_auth=SyntheticAuthority(config,staff_trust)
        st=staff_auth.issue(staff_subject," ".join(ADMIN_ACTIONS)).access
        with LocalStore(StoreConfig(staffroot,"LFC-Staff-System","test")) as store:
            staff_migrate(store);s=StaffRepository(store)
            s.create_organization(org,"Synthetic LFC");s.create_convention(org,con,"Synthetic convention");s.create_venue(org,venue,"Synthetic venue")
            s.create_edition(sscope,con,venue,"Synthetic edition","2027-01-01T00:00:00.000Z","2027-12-01T00:00:00.000Z")
            s.transition(sscope,0,"published")
            seed_test_operator(store,staff_trust,sscope,staff_subject,staff_actor,int(time())+1800)
        staffport=start(ConsoleServer(ConsoleProvider(staffroot,staff_trust,staff_auth,profile="test"),tls,profile="test"))
        win_trust=TrustPolicy(staff_issuer,"lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa",max_access_seconds=1800)
        win_auth=SyntheticAuthority(config,win_trust);wt=win_auth.issue(staff_subject," ".join(ADMIN_ACTIONS)).access
        winport=start(ConsoleServer(ConsoleProvider(staffroot,win_trust,win_auth,profile="test"),tls,profile="test"))
        winlogistics=start(LogisticsServer(LogisticsProvider(staffroot,win_trust,win_auth,profile="test"),tls,profile="test"))
        ref_trust=TrustPolicy("https://ref.synthetic.invalid","lfc-staff-api","service",max_access_seconds=1800)
        ref_auth=SyntheticAuthority(config,ref_trust);ref_token=ref_auth.issue(ref_sub,"staff.event.reference").access
        ref=EventReferenceProvider(staffroot,ref_trust,ref_auth,ServiceDirectory(ref_trust.issuer,ref_sub,ref_actor),
             (Grant(ref_actor,"service",org,event,"staff.event.reference","allow",int(time())+1800),),profile="test")
        refport=start(ReferenceServer(ref,tls,profile="test"))
        staffclient=StaffEventClient(f"https://127.0.0.1:{refport}",lambda:SecretValue(ref_token.encode()),client_tls,profile="test")
        att_trust=TrustPolicy("https://attendee.synthetic.invalid",ANDROID_AUDIENCE,"attendee",max_access_seconds=1800)
        att_auth=SyntheticAuthority(config,att_trust)
        class Verified:
            def inspect(self,token):
                claims=att_auth.inspect(token);claims["lfc_account_verified"]=claims.get("active") is True;return claims
        attendee_proof=Verified()
        at=att_auth.issue(att_subject,"reg.attendee.read-self reg.order.read-self").access
        with LocalStore(StoreConfig(regroot,"LFC-Reg-System","test")) as store:
            reg_migrate(store);RegRepository(store).refresh_event(scope,staffclient,format_timestamp(datetime.fromtimestamp(int(time()),timezone.utc)))
            att_actor=AttendeeAuthority(store,att_trust,attendee_proof).onboard(at)
        badge_key=Ed25519PrivateKey.generate();badge=badge_key.public_key().public_bytes_raw()
        creds=BadgeCredential(SecretValue(badge_key.private_bytes_raw()),badge,profile="test")
        regport=start(RegistrationServer(RegistrationProvider(regroot,att_trust,attendee_proof,staffclient,profile="test",client=ANDROID_CLIENT,badge_credential=creds),tls,profile="test"))
        # Pre-bound exact same actual owning identity, separate connector account issuer/audience.
        sdir=Directory(staff_issuer,staff_subject,staff_actor,"staff")
        adir=Directory(att_trust.issuer,att_subject,att_actor,"attendee")
        # Connector-specific subjects; local trusted pairing binds them to the actual owning actor.
        cs,ca=new_id(),new_id();ci="https://connector.synthetic.invalid"
        cd_staff=Directory(ci,cs,staff_actor,"staff");cd_att=Directory(ci,ca,att_actor,"attendee")
        a=AccountPairing(config,"android-attendee",ci,"lfc-connector-android-attendee","attendee",cd_att,clock=lambda:now[0])
        s=AccountPairing(config,"android-staff",ci,"lfc-connector-android-staff","staff",cd_staff,staff_acr="urn:lfc:test:mfa",clock=lambda:now[0])
        cw=new_id();cd_win=Directory(ci,cw,staff_actor,"staff")
        w=AccountPairing(config,"windows-staff",ci,"lfc-connector-windows-staff","staff",cd_win,staff_acr="urn:lfc:test:mfa",clock=lambda:now[0])
        targets=[ProviderTarget(BenchLane("android-attendee",org,event),regport,client_tls),
                 ProviderTarget(BenchLane("android-staff",org,event),staffport,client_tls),
                 ProviderTarget(BenchLane("windows-staff",org,event),winport,client_tls),
                 ProviderTarget(BenchLane("windows-logistics",org,event),winlogistics,client_tls)]
        links=[AccountLink("android-attendee",att_actor,ProviderCredential(SecretValue(at.encode()),IdentityValidator(att_trust,attendee_proof,adir))),
               AccountLink("android-staff",staff_actor,ProviderCredential(SecretValue(st.encode()),IdentityValidator(staff_trust,staff_auth,sdir))),
               AccountLink("windows-staff",staff_actor,ProviderCredential(SecretValue(wt.encode()),IdentityValidator(win_trust,win_auth,sdir)))]
        gateway=AccountProviderDispatch(config,[a,s,w],targets,links,badge_public_key=badge)
        server=LocalConnector(config,tls,[a,s,w],dispatch=gateway);port=start(server)
        def call(method,path,body=None,token=None,headers=None):
            h=dict(headers or {});data=encode_canonical(body) if body is not None else None
            if data is not None:h["Content-Type"]="application/json"
            if token is not None:h["Authorization"]="Bearer "+token
            conn=http.client.HTTPSConnection("127.0.0.1",port,context=client_tls.context(),timeout=5)
            try:
                conn.request(method,"/connection/v1/"+path,body=data,headers=h);res=conn.getresponse()
                return res.status,json.loads(res.read())
            finally:conn.close()
        atoken=call("POST","android-attendee/exchange",{"code":a.create_local_code(ca,manual=manual).code})[1]["access_token"]
        stoken=call("POST","android-staff/exchange",{"code":s.create_local_code(cs,manual=manual).code})[1]["access_token"]
        wtoken=call("POST","windows-staff/exchange",{"code":w.create_local_code(cw,manual=manual).code})[1]["access_token"]
        status,wprofile=call("GET","windows-staff/profile",token=wtoken)
        assert status==200 and wprofile["lanes"]==["android-attendee","windows-logistics","windows-staff"]
        wp=f"windows-staff/provider/windows-staff/staff/v1/orgs/{org}/events/{event}/console/"
        status,windows_context=call("POST",wp+"session-info",{},wtoken)
        assert status==200 and windows_context["actor_id"]==staff_actor,windows_context
        status,dashboard=call("GET",f"windows-staff/provider/windows-logistics/staff/v1/orgs/{org}/events/{event}/logistics/dashboard",token=wtoken)
        assert status==200,dashboard
        assert call("GET","windows-staff/profile",token=stoken)[0]==403
        assert call("POST",wp+"session-info",{},stoken)[0]==403
        assert call("POST","windows-staff/logout",{},wtoken)==(200,{"status":"logged-out"})
        assert call("POST",wp+"session-info",{},wtoken)[0]==403
        status,aprof=call("GET","android-attendee/profile",token=atoken)
        assert status==200 and aprof["org"]==org and aprof["event"]==event and aprof["badge_key"]==badge.hex()
        assert aprof["lanes"]==["android-attendee"] and "token" not in json.dumps(aprof)
        assert call("GET","android-staff/profile",token=atoken)[0]==403
        ap=f"android-attendee/provider/android-attendee/android-attendee/v1/orgs/{org}/events/{event}/registration/"
        sp=f"android-staff/provider/android-staff/android-staff/v1/orgs/{org}/events/{event}/console/"
        assert call("POST",ap+"onboard",{},atoken)==(200,{"state":"verified"})
        status,opened=call("POST",ap+"session-open",{},atoken);assert status==200,opened
        assert call("POST",ap+"history",{"session":opened["session"]},atoken)==(200,{"orders":[],"truncated":False})
        status,staffprofile=call("POST",sp+"session-info",{},stoken);assert status==200 and staffprofile["actor_id"]==staff_actor,staffprofile
        status,public=call("GET",f"public/provider/android-attendee/public/v1/orgs/{org}/events/{event}/catalog");assert status==200 and public["org_id"]==org
        assert call("POST",sp+"session-info",{},atoken)[0]==403
        assert call("POST",ap+"history",{"session":opened["session"]},stoken)[0]==403
        assert call("POST",sp.replace(event,new_id())+"session-info",{},stoken)[0]==403
        assert call("POST",sp+"session-info",{},stoken,{"X-LFC-Reg-Proof":at})[0]==403
        assert call("GET",f"public/provider/android-attendee/public/v1/orgs/{org}/events/{event}/catalog",token=atoken)[0]==403
        assert call("POST","android-staff/provider/android-owner/owner/v1/nope",{},stoken)[0]==403
        if android_jar is not None:
            if android_probe is None:raise ValueError("Explicit Android probe required.")
            from cryptography import x509
            from cryptography.hazmat.primitives import serialization
            der=x509.load_pem_x509_certificate(cert.read_bytes()).public_bytes(serialization.Encoding.DER)
            probe=root/"android-probe.json"
            fields={"origin":f"https://127.0.0.1:{port}","fingerprint":sha256(der).hexdigest(),"org":org,"event":event,
                    "staff_actor":staff_actor}
            if qr:
                from lfc_foundation.connector.pairing_envelope import PairingEnvelope
                from native_bench.pairing_qr import matrix
                for label,lane,subject in (("attendee",a,ca),("staff",s,cs)):
                    envelope=PairingEnvelope(fields["origin"],fields["fingerprint"],lane.client,lane.create_local_code(subject,replace=True).code)
                    fields[label+"_qr"]=["".join("1" if pixel else "0" for pixel in row) for row in matrix(envelope)]
            else:
                fields["attendee_code"]=a.create_local_code(ca,manual=manual).code
                fields["staff_code"]=s.create_local_code(cs,manual=manual).code
            fd=os.open(probe,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,"w") as out:json.dump(fields,out)
            classes=root/"android-probe-classes";classes.mkdir()
            run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-Xlint:all","-Werror","-cp",str(android_jar),
                 "-d",str(classes),str(android_probe)],check=True,timeout=30)
            run(["java","-cp",os.pathsep.join((str(classes),str(android_jar))),
                 "lfc.android.AccountGatewayProbe",str(probe)],check=True,timeout=45)
        if windows_probe is not None:
            from cryptography import x509
            from cryptography.hazmat.primitives import serialization
            from datetime import timedelta
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.hazmat.primitives import hashes
            from cryptography.x509.oid import NameOID
            import ipaddress
            der=x509.load_pem_x509_certificate(cert.read_bytes()).public_bytes(serialization.Encoding.DER)
            other_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
            name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Unrelated synthetic test CA")])
            when=datetime.now(timezone.utc)
            other=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(other_key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(when-timedelta(minutes=1))
                .not_valid_after(when+timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),critical=False)
                .sign(other_key,hashes.SHA256()).public_bytes(serialization.Encoding.DER))
            cert_file=root/"windows-ca.der";cert_file.write_bytes(der)
            wrong_file=root/"windows-unrelated-ca.der";wrong_file.write_bytes(other)
            probe=root/"windows-probe.json"
            fields={"origin":f"https://127.0.0.1:{port}","fingerprint":sha256(der).hexdigest(),"certificate":str(cert_file),
                    "wrong_fingerprint":sha256(other).hexdigest(),"wrong_certificate":str(wrong_file),
                    "org":org,"event":event,"code":w.create_local_code(cw,manual=manual).code,"actor":staff_actor}
            fd=os.open(probe,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,"w") as out:json.dump(fields,out)
            run([str(windows_probe),str(probe)],check=True,timeout=45)
        cd_staff.active=False
        assert call("POST",sp+"session-info",{},stoken)[0]==403
        now[0]+=1600
        assert call("POST",ap+"history",{"session":opened["session"]},atoken)[0]==403
        print(f"Exact {cohort_name} actual owning providers: one verified TLS account origin, attendee session and history, scoped Android/Windows staff current context, Windows logistics and logout, public catalog, cross-client/event/owner/proof-header denial, revoke/expiry passed.")
    return 0


if __name__=="__main__":
    from argparse import ArgumentParser
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("staff",type=Path);parser.add_argument("reg",type=Path)
    parser.add_argument("android_jar",type=Path,nargs="?");parser.add_argument("android_probe",type=Path,nargs="?")
    parser.add_argument("--windows-probe",type=Path)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--manual",action="store_true",help="Use the new explicit short TEST pairing challenge.")
    mode.add_argument("--qr",action="store_true",help="Supply actual local QR matrices to the new Android scan probe.")
    args=parser.parse_args()
    raise SystemExit(main(*(p.resolve() if p else None for p in (args.staff,args.reg,args.android_jar,args.android_probe,args.windows_probe)),manual=args.manual,qr=args.qr))
