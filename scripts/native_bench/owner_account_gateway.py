"""Separate ULA/key-bound synthetic Master control plane on the SAME owning event."""
from base64 import b64encode
from contextlib import contextmanager,ExitStack
from dataclasses import dataclass,field
from datetime import datetime,timedelta,timezone
from hashlib import sha256
from ipaddress import IPv6Address,IPv6Network
from pathlib import Path
from threading import Thread
from time import time
import os,json

ULA=IPv6Network("fc00::/7")

@dataclass
class OwnerGateway:
    origin:str
    certificate:bytes=field(repr=False)
    inventory:tuple=field(repr=False)
    metadata:dict=field(repr=False)
    bound:object=field(repr=False)
    ordinary:object=field(repr=False)
    fixture_keys:dict|None=field(repr=False,default=None)
    cert_path:Path|None=field(repr=False,default=None)
    fixture_level0_key:object|None=field(repr=False,default=None)
    def proof(self,client):
        if not self.ordinary.active() or client not in ("windows","android"):raise ValueError("Current local synthetic owner required.")
        # This is a private fixture credential, never part of a public profile or browser tile.
        return Path(self.metadata["proof_files"][client]).read_text().strip()
    def export_public(self,output):
        if self.fixture_keys is not None or not self.ordinary.active():raise ValueError("Approved active ULA test owner required.")
        output.mkdir(mode=0o700)
        from lfc_owner.identity.sessions import CLIENTS
        rows=tuple(self.bound.inventory.copy().values()) if hasattr(self.bound,"inventory") else self.inventory
        for row in rows:
            client=next(c for c,a in CLIENTS.items() if a==row.audience)
            now=int(time());remaining=self.ordinary.remaining()
            if remaining<=0:raise ValueError("Owner test bench expired.")
            public={"schema_version":1,"profile":"synthetic-owner-device","origin":self.origin,
                "org":self.metadata["org_id"],"event":self.metadata["event_id"],"device":row.device_id,"approved_ipv6":row.ipv6,
                "ca_b64":b64encode(self.certificate).decode("ascii"),"ca_sha256":sha256(self.certificate).hexdigest(),
                "spki_sha256":row.fingerprint,"issued_at_epoch":now,"expires_at_epoch":now+remaining}
            path=output/f"owner-{client}-{row.device_id}.json"
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,"w") as out:json.dump(public,out,separators=(",",":"),sort_keys=True)

@contextmanager
def start_owner_gateway(root,state,binding,internal_tls,client_tls,staffroot,regroot,rail,rail_public,*,level0_config=None,update_reader=None,wake=None):
    # All imports occur after the exact shared Foundation and signed-candidate pin verification.
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import rsa,ec
    from cryptography.x509.oid import NameOID
    from lfc_foundation.config import Config
    from lfc_foundation.identity import TrustPolicy,SyntheticAuthority
    from lfc_foundation.permissions import OwnerSummaryAuthority,Grant
    from lfc_foundation.security import SecretValue,TlsServerPolicy
    from lfc_foundation.values import new_id
    from staff_system.integration import ServiceDirectory
    from staff_system.summary import OwnerSummaryProvider as StaffSummary,OwnerSummaryServer as StaffServer
    from reg_system.summary import OwnerSummaryProvider as RegSummary,OwnerSummaryServer as RegServer
    from lfc_owner.summary.gateway import OwnerSummaryClient,SummaryGateway
    from lfc_owner.identity.fixture import owner_fixture
    from lfc_owner.identity.bound_inventory import load_inventory
    from lfc_owner.identity.bound_provider import BoundOwnerProvider
    from lfc_owner.device_http import BoundOwnerServer
    bind,inventory_path,probe=binding
    address=IPv6Address(bind)
    if (probe and address!=IPv6Address("::1")) or (not probe and address not in ULA):
        raise ValueError("Explicit owner ULA or local denial probe required.")
    directory=root/"owner-bound";directory.mkdir(mode=0o700)
    proof_directory=directory/"proofs";proof_directory.mkdir(mode=0o700)
    fixture_keys=None
    if probe:
        fixture_keys={client:ec.generate_private_key(ec.SECP256R1()) for client in ("windows","android")}
        devices=[{"client":client,"device_id":new_id(),"ipv6":peer,"spki_b64":b64encode(fixture_keys[client].public_key().public_bytes(
                serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode("ascii")}
                for client,peer in (("windows","fd12::10"),("android","fd12::11"))]
        inventory_path=directory/"inventory.json"
        fd=os.open(inventory_path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as out:json.dump({"schema_version":1,"devices":devices},out)
    if inventory_path is None:raise ValueError("Explicit approved owner test inventory required.")
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    now=datetime.now(timezone.utc);name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"LFC separate owner device test gateway")])
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(address)]),critical=False).sign(key,hashes.SHA256()))
    pem,private=directory/"owner-ca.pem",directory/"owner-key.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    fd=os.open(private,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"wb") as out:out.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    config=Config(profile="test");org,event=state["org"],state["event"]
    def service(provider,audience,action):
        trust=TrustPolicy("https://summary.synthetic.invalid",audience,"service",max_access_seconds=1800)
        issuer=SyntheticAuthority(config,trust);subject,actor=new_id(),new_id()
        proof=issuer.issue(subject,action).access
        authority=OwnerSummaryAuthority(config,provider,trust,issuer,ServiceDirectory(trust.issuer,subject,actor),
            (Grant(actor,"service",org,event,action,"allow",int(time())+1800),))
        return authority,SecretValue(proof.encode())
    staff_auth,staff_proof=service("LFC-Staff-System","lfc-staff-owner-summary-api","staff.owner-summary.read")
    reg_auth,reg_proof=service("LFC-Reg-System","lfc-reg-owner-summary-api","reg.owner-summary.read")
    with ExitStack() as cleanup:
        def serve(server):
            cleanup.enter_context(server);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            def stop():server.shutdown();thread.join(3)
            cleanup.callback(stop)
            return server
        ss=serve(StaffServer(StaffSummary(staffroot,staff_auth,profile="test"),internal_tls,profile="test"))
        rs=serve(RegServer(RegSummary(regroot,reg_auth,rail,rail_public,profile="test"),internal_tls,profile="test"))
        clients={p:OwnerSummaryClient(p,f"https://127.0.0.1:{s.server_port}",client_tls,lambda proof=proof:proof)
            for p,s,proof in (("LFC-Staff-System",ss,staff_proof),("LFC-Reg-System",rs,reg_proof))}
        summary=SummaryGateway(org,event,clients)
        updates=None
        if update_reader is not None:
            from secrets import token_urlsafe
            from lfc_foundation.ecosystem.status_server import TestStatusServer
            from lfc_owner.updates.gateway import UpdateStatusGateway
            status_proof=SecretValue(token_urlsafe(32).encode())
            status_server=serve(TestStatusServer(update_reader,status_proof,internal_tls,org,event,profile="test"))
            updates=UpdateStatusGateway(org,event,f"https://127.0.0.1:{status_server.server_port}",client_tls,lambda:status_proof)
        provider,metadata=cleanup.enter_context(owner_fixture(config,internal_tls,summary=summary,proof_directory=proof_directory,**({"updates":updates} if updates is not None else {})))
        inventory=load_inventory(inventory_path,provider,metadata)
        bound=BoundOwnerProvider(config,provider,inventory)
        if wake is not None:
            from secrets import token_urlsafe
            from lfc_foundation.ecosystem.wake_server import TestWakeServer
            from lfc_owner.updates.wake_gateway import BenchCheckGateway
            from lfc_owner.level0.wake_actions import BenchCheckActions
            wake_control, ledger_root=wake
            wake_proof=SecretValue(token_urlsafe(32).encode())
            wake_server=serve(TestWakeServer(wake_control,wake_proof,internal_tls,org,event,profile="test"))
            wake_gateway=BenchCheckGateway(org,event,f"https://127.0.0.1:{wake_server.server_port}",client_tls,lambda:wake_proof)
            actions=BenchCheckActions(config,ledger_root,wake_gateway)
            cleanup.callback(actions.close)
            bound.configure_bench_check(actions)
        fixture_level0_key=None
        if level0_config is not None:
            # Explicit TEST release trust inputs, never an arbitrary network destination.
            from lfc_foundation.release.artifacts import read_artifact
            from lfc_owner.identity.device_admin import DeviceAdministration
            from lfc_owner.identity.sessions import CLIENTS
            from lfc_owner.level0.releases import VerifiedRelease
            from lfc_owner.level0.promotion import PromotionActions
            from lfc_foundation.identity.owner_device import OwnerDevice
            baseline,baseline_key,candidate,candidate_key,candidate_inventory=level0_config
            old=VerifiedRelease(baseline,read_artifact(baseline_key.parent,baseline_key.name,32),"linux-x86_64-cpython312",clock=time,known_good=True)
            new=VerifiedRelease(candidate,read_artifact(candidate_key.parent,candidate_key.name,32),"linux-x86_64-cpython312",clock=time)
            if probe:
                fixture_level0_key=ec.generate_private_key(ec.SECP256R1())
                actor=next(row.actor_id for row in inventory if row.audience==CLIENTS["windows"])
                candidates=(OwnerDevice(new_id(),actor,CLIENTS["windows"],"fd12::12",fixture_level0_key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)),)
            else:
                candidates=load_inventory(candidate_inventory,provider,metadata,candidates=True)
            admin=DeviceAdministration(bound,directory/"device-admin",candidates);cleanup.callback(admin.close)
            promotions=PromotionActions(config,directory/"promotion",org,event,old,new);cleanup.callback(promotions.close)
            bound.configure_level0(devices=admin,promotions=promotions)
        server=serve(BoundOwnerServer(config,str(address),0,TlsServerPolicy(pem,private),bound))
        yield OwnerGateway("https://"+server.authority,cert.public_bytes(serialization.Encoding.DER),inventory,metadata,bound,state["gateway"],fixture_keys,pem,fixture_level0_key)
