"""Actual Python owner challenge verified/signed with Java JCA and C++ OpenSSL."""
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
import os
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from lfc_foundation.config import Config
from lfc_foundation.connector import OwnerRequestProof
from lfc_foundation.identity import OwnerBinding,OwnerIdentityValidator,OwnerTestIssuer,OwnerTrust,IdentityError
from lfc_foundation.identity.owner_device import OwnerDevice,OwnerDeviceGate
from lfc_foundation.values import new_id


def main():
    config=Config(profile="test")
    issuer="https://owner.synthetic.invalid"
    devices={}
    gates={}
    for name in ("android","windows"):
        actor,subject,device=new_id(),new_id(),new_id()
        trust=OwnerTrust(issuer,f"lfc-owner-{name}-api","urn:lfc:test:mfa")
        tokens=OwnerTestIssuer(config,trust,clock=lambda:1000)
        token=tokens.issue(subject,"owner.status.read")
        class Directory:
            def __init__(self,actor,subject):self.actor,self.subject=actor,subject
            def resolve(self,iss,sub):return OwnerBinding(self.actor,True) if (iss,sub)==(issuer,self.subject) else None
        identity=OwnerIdentityValidator(trust,tokens,Directory(actor,subject),clock=lambda:1000)
        private=ec.generate_private_key(ec.SECP256R1())
        public=private.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        registration=OwnerDevice(device,actor,trust.audience,"fd12:3456::10" if name=="android" else "fd12:3456::11",public)
        gates[name]=OwnerDeviceGate(config,identity,[registration],clock=lambda:10)
        devices[name]=(private,registration,token)
    proof=OwnerRequestProof(gates)
    with TemporaryDirectory(prefix="lfc-owner-proof-") as temp:
        work=Path(temp)
        cpp=work/"owner-proof-probe"
        run(["g++","-std=c++20","-Wall","-Wextra","-Werror","-pedantic","-I",str(ROOT/"native/windows"),
             str(ROOT/"native/windows/owner_device_proof.cpp"),str(ROOT/"tests/native/windows/owner_device_proof_probe.cpp"),
             "-lcrypto","-o",str(cpp)],check=True)
        run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-Xlint:all","-Werror","-d",str(work),
             str(ROOT/"native/android/lfc/connector/OwnerDeviceProof.java"),
             str(ROOT/"tests/native/android/lfc/connector/OwnerDeviceProofProbe.java")],check=True)
        for name,(private,registered,token) in devices.items():
            for command in ("summary-status","device-admin-execute","promotion-execute","bench-check-review","bench-check-queue"):
                target=work/(name+"-"+command)
                target.mkdir(mode=0o700)
                path=f"/owner/v1/{name}/orgs/{new_id()}/events/{new_id()}/devices/{registered.device_id}/{command}"
                body=b'{"synthetic":"exact test body"}'
                challenge=proof.challenge(registered.ipv6,token,path,body)
                files={"meta.txt":("\n".join((challenge.challenge_id,registered.audience,registered.device_id,
                     registered.ipv6,registered.fingerprint,path))+"\n").encode(),
                     "challenge.bin":challenge.message,"public.der":registered.public_key_der,"body.json":body,
                     "test-token.txt":token.encode(),"disposable-private.der":private.private_bytes(
                         serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())}
                for label,raw in files.items():
                    fd=os.open(target/label,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                    with os.fdopen(fd,"wb") as f:f.write(raw)
                cmd=["java","-cp",str(work),"lfc.connector.OwnerDeviceProofProbe",str(target)] if name=="android" else [str(cpp),str(target)]
                run(cmd,check=True)
                signature=(target/"signature.bin").read_bytes()
                accepted=proof.authorize(registered.ipv6,token,path,body,challenge.challenge_id,signature)
                assert accepted.principal.actor_id==registered.actor_id and accepted.request.body==body
                try:proof.authorize(registered.ipv6,token,path,body,challenge.challenge_id,signature)
                except IdentityError:pass
                else:raise AssertionError("Challenge replay accepted")
    print("Actual Java JCA and C++ OpenSSL exact owner IPv6/request-bound signature probes passed; OS enrollment and physical IPv6 untested.")


if __name__=="__main__":
    main()
