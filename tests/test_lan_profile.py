"""Python signer and independent Java verifier; no network or actual device."""
from datetime import datetime,timezone,timedelta
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
from base64 import b64encode,b64decode
from shutil import which
from unittest import TestCase
import subprocess
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa,padding,ec
from cryptography.x509.oid import NameOID
from lfc_foundation.config import Config
from lfc_foundation.ecosystem.lan_profile import issue,verify,AUDIENCES,DOMAIN,UPDATE_DOMAIN
from lfc_foundation.values import new_id,decode_canonical,encode_canonical

ROOT=Path(__file__).resolve().parents[1]
class BenchProfileTest(TestCase):
    def test_signed_profile_python_and_java_interop(self):
        now=int(time());instant=datetime.fromtimestamp(now,timezone.utc)
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"LFC synthetic bench")])
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(instant-timedelta(seconds=5))
              .not_valid_after(instant+timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
              .add_extension(x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("192.168.1.25"))]),critical=False)
              .sign(key,hashes.SHA256())).public_bytes(serialization.Encoding.DER)
        org,event,device=new_id(),new_id(),new_id()
        with TemporaryDirectory(prefix="lfc-profile-test-") as t:
            tmp=Path(t);classes=tmp/"classes";classes.mkdir();file=tmp/"profile.json"
            java=which("java")
            if java:
                subprocess.run([java,"-m","jdk.compiler/com.sun.tools.javac.Main","-source","8","-target","8","-Xlint:all,-options","-Werror","-d",str(classes),
                    str(ROOT/"native/android/lfc/bench/BenchProfile.java"),str(ROOT/"tests/native/android/lfc/bench/BenchProfileTest.java")],check=True,timeout=40)
            for audience,roles in AUDIENCES.items():
                ports={p:15000+i for i,p in enumerate(sorted(roles))}
                args=dict(audience=audience,org=org,event=event,device=device,ports=ports,fixture_epoch=1800000000,issued_epoch=now,
                          expires_epoch=now+900,certificate_der=cert,key=key,badge_public_key=b"x"*32 if audience=="attendee-staff-android" else None)
                raw,fingerprint=issue(Config(profile="test"),**args)
                def check(data,chosen=audience,fp=fingerprint,clock=now,expect=True):
                    if expect:
                        row,der=verify(data,audience=chosen,expected_fingerprint=fp,now=clock)
                        self.assertEqual(der,cert);self.assertEqual(row["host"],"192.168.1.25")
                    else:
                        with self.assertRaises(ValueError):verify(data,audience=chosen,expected_fingerprint=fp,now=clock)
                    if not java:return
                    file.write_bytes(data)
                    result=subprocess.run([java,"-cp",str(classes),"lfc.bench.BenchProfileTest",str(file),chosen,fp,str(clock)],capture_output=True,text=True,timeout=10)
                    self.assertEqual(result.returncode,0 if expect else 2,result)
                    if expect:self.assertEqual(result.stdout.strip(),f"{chosen} 192.168.1.25 {org} {event} {device}")
                    else:self.assertEqual(result.stdout,"")
                check(raw)
                point=ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)
                update={"port_update":16000,"update_channel":"development-test","update_host_platform":"linux-armv7-cpython313","update_host_key_id":"1"*64,
                        "update_manifest_sha256":"2"*64,"update_release_id":new_id(),"update_public_point":point.hex(),"update_sequence":1}
                upgraded,_=issue(Config(profile="test"),**args,update=update);check(upgraded)
                self.assertEqual(verify(upgraded,audience=audience,expected_fingerprint=fingerprint,now=now)[0]["schema_version"],2)
                outer=decode_canonical(upgraded);ur=decode_canonical(b64decode(outer["payload"]))
                for change in ({"port_update":next(iter(ports.values()))},{"update_channel":"production"},{"update_host_platform":"linux-x86_64-cpython312"},
                              {"update_public_point":"03"+"a"*128},{"update_manifest_sha256":"invalid"},{"update_sequence":0},{"update_release_id":"bad"}):
                    payload=encode_canonical(ur|change);sig=key.sign(UPDATE_DOMAIN+payload,padding.PKCS1v15(),hashes.SHA256())
                    check(encode_canonical(outer|{"payload":b64encode(payload).decode(),"signature":b64encode(sig).decode()}),expect=False)
                sig=key.sign(DOMAIN+b64decode(outer["payload"]),padding.PKCS1v15(),hashes.SHA256())
                check(encode_canonical(outer|{"signature":b64encode(sig).decode()}),expect=False)
                check(raw,chosen=next(x for x in AUDIENCES if x!=audience),expect=False)
                check(raw,fp="0"*64,expect=False);check(raw,clock=now+900,expect=False)
                e=decode_canonical(raw);s=e["signature"];e["signature"]=("A" if s[0]!="A" else "B")+s[1:]
                check(encode_canonical(e),expect=False)
                original=decode_canonical(raw);row=decode_canonical(b64decode(original["payload"]))
                for change in ({"host":"8.8.8.8"},{"host":"192.168.1.26"},{"device":"wrong"},{"profile":"production"},
                               {"expires_epoch":now+1801},{next(iter(roles)):0}):
                    data=encode_canonical(row|change)
                    signed=key.sign(DOMAIN+data,padding.PKCS1v15(),hashes.SHA256())
                    check(encode_canonical(original|{"payload":b64encode(data).decode(),"signature":b64encode(signed).decode()}),expect=False)
                with self.assertRaises(ValueError):issue(Config(profile="local"),**args)
                with self.assertRaises(ValueError):issue(Config(profile="test"),**(args|{"expires_epoch":now+1801}))
                with self.assertRaises(ValueError):issue(Config(profile="test"),**(args|{"ports":ports|{"port_unknown":1}}))
