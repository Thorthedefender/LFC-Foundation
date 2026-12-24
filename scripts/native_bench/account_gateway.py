"""Single-origin synthetic account gateway; no provider proof export."""
from contextlib import contextmanager
from dataclasses import dataclass,field
from datetime import datetime,timedelta,timezone
from hashlib import sha256
from ipaddress import IPv4Address
from pathlib import Path
from threading import Thread
from time import monotonic
import os

@dataclass(frozen=True)
class Gateway:
    origin:str
    certificate:Path
    fingerprint:str
    _pairings:dict=field(repr=False)
    _subjects:dict=field(repr=False)
    _server:object=field(repr=False)
    def active(self):return self._server.active()
    def local_attendee_available(self):return getattr(self._server,"local_attendee",None) is not None
    def local_staff_available(self):return getattr(self._server,"local_staff",None) is not None
    def remaining(self):return max(0,int(self._server.deadline-monotonic()))
    def manual_available(self,client):
        return client in self._pairings and getattr(self._pairings[client],"manual_pairing_supported",False) is True
    def qr_available(self,client):
        return client in self._pairings and getattr(self._pairings[client],"qr_pairing_supported",False) is True
    def qr(self,client):
        if not self.active() or not self.qr_available(client):
            raise ValueError("QR pairing requires reviewed current runtime.")
        from lfc_foundation.connector.pairing_envelope import PairingEnvelope
        code=self._pairings[client].create_local_code(self._subjects[client],replace=True).code
        return PairingEnvelope(self.origin,self.fingerprint,client,code)
    def code(self,client,*,manual=False):
        if not self.active() or client not in self._pairings or type(manual) is not bool:
            raise ValueError("Current synthetic client required.")
        if manual:
            if not self.manual_available(client):raise ValueError("Manual pairing requires reviewed current runtime.")
            return self._pairings[client].create_local_code(self._subjects[client],manual=True).code
        # Preserve the exact old-runtime call signature.
        return self._pairings[client].create_local_code(self._subjects[client]).code

def make_gateway_certificate(root,bind):
    """Fresh private test trust; only DER and independent fingerprint export."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    directory=root/"account-gateway";directory.mkdir(mode=0o700)
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    now=datetime.now(timezone.utc);name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"LFC private synthetic account gateway")])
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(hours=1))
          .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
          .add_extension(x509.SubjectAlternativeName([x509.IPAddress(IPv4Address(bind))]),critical=False).sign(key,hashes.SHA256()))
    pem,der,secret=(directory/n for n in ("server-ca.pem","server-ca.der","server-key.pem"))
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM));data=cert.public_bytes(serialization.Encoding.DER);der.write_bytes(data)
    fd=os.open(secret,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"wb") as out:out.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    return pem,der,secret,data

@contextmanager
def start_account_gateway(root,state,binding,upstream_tls,credentials,fixture_clock,local_attendee_ports=None,local_staff=None):
    # Imported only after the independently pinned Website bootstraps Foundation55.
    from lfc_foundation.config import Config
    from lfc_foundation.connector import AccountPairing,AccountProviderDispatch,AccountLink,ProviderCredential,ProviderTarget,LocalConnector
    from lfc_foundation.ecosystem.lan_bridge import BenchBinding
    from lfc_foundation.ecosystem.lan_routes import BenchLane
    from lfc_foundation.identity import SubjectBinding
    from lfc_foundation.security import TlsServerPolicy
    from lfc_foundation.values import new_id

    bind,clients,lifetime,probe=binding
    verified_binding=BenchBinding(bind,tuple(clients),lifetime,probe)
    if not 60<=lifetime<=900:raise ValueError("Bounded account fixture lifetime.")
    pem,der,secret,data=make_gateway_certificate(root,bind)
    config=Config(profile="test")
    issuer="https://connector.synthetic.invalid"
    class Directory:
        def __init__(self,subject,actor,realm):self.subject,self.actor,self.realm=subject,actor,realm
        def resolve(self,seen,subject):
            return SubjectBinding(self.actor,self.realm,True) if (seen,subject)==(issuer,self.subject) else None
    accounts,subjects,links={},{},[]
    for client,(actor,primary,registration) in credentials.items():
        realm="attendee" if client=="android-attendee" else "staff"
        subject=new_id();subjects[client]=subject
        accounts[client]=AccountPairing(config,client,issuer,"lfc-connector-"+client,realm,Directory(subject,actor,realm),
            staff_acr="urn:lfc:test:mfa" if realm=="staff" else None)
        links.append(AccountLink(client,actor,ProviderCredential(*primary),ProviderCredential(*registration) if registration is not None else None))
    targets=[]
    for lane,port in state["ports"].items():
        device=state[lane.split("-")[0]+"_device"] if lane.endswith("-offline") else None
        targets.append(ProviderTarget(BenchLane(lane,state["org"],state["event"],device),port,upstream_tls))
    dispatch=AccountProviderDispatch(config,tuple(accounts.values()),tuple(targets),tuple(links),
        badge_public_key=bytes.fromhex(state["badge_public_key"]),fixture_clock=fixture_clock)
    with LocalConnector(config,TlsServerPolicy(pem,secret),tuple(accounts.values()),dispatch=dispatch,binding=verified_binding) as server:
        if local_attendee_ports is not None:
            from .local_attendee_gateway import LocalAttendeeGateway,LocalAttendeeHandler
            server.local_attendee=LocalAttendeeGateway(state["org"],state["event"],*local_attendee_ports,upstream_tls,
                fixture_clock,state["badge_public_key"],lambda:max(0,int(server.deadline-server.timer())))
            server.RequestHandlerClass=LocalAttendeeHandler
        if local_staff is not None:
            if local_attendee_ports is None:raise ValueError("Combined account handlers require both reviewed contracts.")
            from .local_staff_gateway import LocalStaffGateway,LocalStaffHandler
            port,ports,staff_clock=local_staff
            server.local_staff=LocalStaffGateway(state["org"],state["event"],port,ports,upstream_tls,staff_clock,
                lambda:max(0,int(server.deadline-server.timer())))
            server.RequestHandlerClass=LocalStaffHandler
        thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        try:yield Gateway(server.origin,der,sha256(data).hexdigest(),accounts,subjects,server)
        finally:
            server.shutdown();thread.join(3)
            if local_staff is not None:server.local_staff.close()
            if local_attendee_ports is not None:server.local_attendee.close()
