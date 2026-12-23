from hashlib import sha256
import unittest
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from lfc_foundation.config import Config
from lfc_foundation.connector import OwnerRequest,OwnerRequestProof
from lfc_foundation.identity import OwnerBinding,OwnerIdentityValidator,OwnerTestIssuer,OwnerTrust,IdentityError
from lfc_foundation.identity.owner_device import OwnerDevice,OwnerDeviceGate
from lfc_foundation.values import new_id


class RequestProofTests(unittest.TestCase):
    def setUp(self):
        config=Config(profile="test")
        self.gates,self.keys,self.registered,self.tokens={}, {}, {}, {}
        self.org,self.event=new_id(),new_id()
        for platform in ("android","windows"):
            actor,subject,device=new_id(),new_id(),new_id()
            trust=OwnerTrust("https://owner.synthetic.invalid",f"lfc-owner-{platform}-api","urn:test:mfa")
            issuer=OwnerTestIssuer(config,trust,clock=lambda:1000)
            self.tokens[platform]=issuer.issue(subject,"owner.status.read")
            class Directory:
                def __init__(self,a,s):self.actor,self.subject=a,s
                def resolve(self,iss,sub):return OwnerBinding(self.actor,True) if sub==self.subject else None
            identity=OwnerIdentityValidator(trust,issuer,Directory(actor,subject),clock=lambda:1000)
            private=ec.generate_private_key(ec.SECP256R1())
            public=private.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
            registered=OwnerDevice(device,actor,trust.audience,"fd12::10" if platform=="android" else "fd12::11",public)
            self.gates[platform]=OwnerDeviceGate(config,identity,[registered],clock=lambda:10)
            self.keys[platform],self.registered[platform]=private,registered
        self.proof=OwnerRequestProof(self.gates)
        self.body=b'{"session":"synthetic","target":"registered"}'

    def path(self,platform="android",command="summary-status"):
        return f"/owner/v1/{platform}/orgs/{self.org}/events/{self.event}/devices/{self.registered[platform].device_id}/{command}"

    def sign(self,platform="android"):
        p=self.path(platform)
        peer=self.registered[platform].ipv6
        token=self.tokens[platform]
        c=self.proof.challenge(peer,token,p,self.body)
        sig=self.keys[platform].sign(c.message,ec.ECDSA(hashes.SHA256()))
        return peer,token,p,c.challenge_id,sig

    def test_typed_exact_digest(self):
        path=self.path()
        expected=sha256(b"LFC-OWNER-REQUEST-V1\nPOST\n"+path.encode()+b"\n"+sha256(self.body).hexdigest().encode()).hexdigest()
        self.assertEqual(OwnerRequest(path,self.body).digest,expected)
        for malformed in (path+"/other",self.path(command="shell"),self.path(command="arbitrary-sql"),path+"?x=1"):
            with self.subTest(malformed=malformed),self.assertRaises(IdentityError):
                OwnerRequest(malformed,self.body)
        for body in (b'{"x":1,"x":2}',b'[]',b'{"x":1.5}',b' ' * 8193):
            with self.subTest(body=body[:32]),self.assertRaises(IdentityError):
                OwnerRequest(path,body)

    def test_exact_route_raw_body_and_peer_proof(self):
        for kwargs in ({"body":b'{"session": "synthetic","target":"registered"}'},
                       {"path":self.path(command="target-status")},
                       {"peer":"fd12::99"}):
            peer,token,path,c,sig=self.sign()
            with self.assertRaises(IdentityError):
                self.proof.authorize(kwargs.get("peer",peer),token,kwargs.get("path",path),
                                     kwargs.get("body",self.body),c,sig)
        peer,token,path,c,sig=self.sign()
        accepted=self.proof.authorize(peer,token,path,self.body,c,sig)
        self.assertEqual(accepted.principal.actor_id,self.registered["android"].actor_id)
        self.assertEqual(accepted.request.body,self.body)
        with self.assertRaises(IdentityError):
            self.proof.authorize(peer,token,path,self.body,c,sig)

    def test_explicit_level0_commands_and_exact_cross_command_denial(self):
        commands=("device-admin-list","device-admin-preview","device-admin-approve","device-admin-execute",
                  "promotion-list","promotion-preview","promotion-approve","promotion-execute",
                  "bench-check-review","bench-check-queue")
        for platform in ("android","windows"):
            for command in commands:
                path=self.path(platform,command);token=self.tokens[platform];peer=self.registered[platform].ipv6
                challenge=self.proof.challenge(peer,token,path,self.body)
                signature=self.keys[platform].sign(challenge.message,ec.ECDSA(hashes.SHA256()))
                self.assertEqual(self.proof.authorize(peer,token,path,self.body,challenge.challenge_id,signature).request.path,path)
            path=self.path(platform,"device-admin-execute")
            challenge=self.proof.challenge(peer,token,path,self.body)
            signature=self.keys[platform].sign(challenge.message,ec.ECDSA(hashes.SHA256()))
            with self.assertRaises(IdentityError):
                self.proof.authorize(peer,token,self.path(platform,"promotion-execute"),self.body,challenge.challenge_id,signature)
            path=self.path(platform,"bench-check-review")
            challenge=self.proof.challenge(peer,token,path,self.body)
            signature=self.keys[platform].sign(challenge.message,ec.ECDSA(hashes.SHA256()))
            with self.assertRaises(IdentityError):
                self.proof.authorize(peer,token,self.path(platform,"bench-check-queue"),self.body,challenge.challenge_id,signature)
            for command in ("device-admin-shell","promotion-install-all","device-admin-add-arbitrary","bench-check-dispatch","bench-check-install"):
                with self.assertRaises(IdentityError):OwnerRequest(self.path(platform,command),self.body)

    def test_no_cross_platform_gate_or_origin_fallback(self):
        with self.assertRaises(IdentityError):
            OwnerRequestProof({"android":self.gates["windows"],"windows":self.gates["android"]})
        with self.assertRaises(IdentityError):
            self.proof.challenge("192.168.1.65",self.tokens["android"],self.path(),self.body)
        with self.assertRaises(IdentityError):
            self.proof.challenge(self.registered["windows"].ipv6,self.tokens["android"],self.path("windows"),self.body)
