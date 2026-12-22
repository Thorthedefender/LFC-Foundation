"""Generate real disposable Ed25519 receipts and verify them in Python/C++/Java."""
from datetime import datetime,timezone
from hashlib import sha256
from pathlib import Path
import subprocess,tempfile,re
from http.server import HTTPServer,BaseHTTPRequestHandler
from threading import Thread
from lfc_foundation.security import TlsServerPolicy,TlsClientPolicy
from lfc_foundation.ecosystem.transport import FixedTlsSource
from lfc_foundation.ecosystem.native_p256 import check_p256_metadata
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec,utils
from lfc_foundation.security import SecretValue
from lfc_foundation.values import new_id,format_timestamp,encode_canonical,decode_canonical
from lfc_foundation.ecosystem.manifest import LANES,NATIVE,build_release,sign_release,verify_release,compatibility_evidence,ReleaseError
from lfc_foundation.ecosystem.native_receipt import DOMAIN,issue_receipt,verify_receipt,verify_receipt_binding
from lfc_foundation.ecosystem.native_p256 import DOMAIN as P256_DOMAIN,ORDER,issue_p256_signature,verify_p256_receipt,public_point

ROOT=Path(__file__).resolve().parents[1]
CHANNEL="development-test";HOST="linux-x86_64-cpython312";NOW=1797960000


def main():
    with tempfile.TemporaryDirectory(prefix="lfc-receipt-cross-language-") as temp:
        root=Path(temp);cpp=root/"verify";classes=root/"classes";classes.mkdir()
        subprocess.run(["g++","-std=c++20","-Wall","-Wextra","-Werror","-pedantic","-I",str(ROOT/"native/windows"),
            str(ROOT/"native/windows/update_receipt.cpp"),str(ROOT/"native/windows/update_source.cpp"),str(ROOT/"native/windows/update_stage.cpp"),str(ROOT/"native/windows/update_curl.cpp"),str(ROOT/"tests/native/windows/update_receipt_test.cpp"),"-lcrypto","-lcurl","-o",str(cpp)],check=True,timeout=90)
        subprocess.run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-source","8","-target","8","-Xlint:all,-options","-Werror","-d",str(classes),
            str(ROOT/"native/android/lfc/bench/BenchProfile.java"),str(ROOT/"native/android/lfc/update/NativeOffer.java"),str(ROOT/"native/android/lfc/update/NativeOfferSource.java"),str(ROOT/"native/android/lfc/update/NativeStage.java"),str(ROOT/"tests/native/android/lfc/update/NativeOfferTest.java")],check=True,timeout=60)
        private=Ed25519PrivateKey.generate();public=private.public_key().public_bytes_raw();secret=SecretValue(private.private_bytes_raw())
        companion=ec.generate_private_key(ec.SECP256R1());point=public_point(companion)
        host_key_id=sha256(public).hexdigest()
        components={}
        for lane,(_,extension,_) in LANES.items():
            name=lane+"."+extension; (root/name).write_bytes(("synthetic receipt lane "+lane).encode())
            components[lane]={"name":name,"version":"0.1.0-dev.2","source_commit":"a"*40}
        evidence=compatibility_evidence(root,components,["synthetic test receipt interoperability"])
        stamp=lambda t:format_timestamp(datetime.fromtimestamp(t,timezone.utc))
        raw=build_release(root,release_id=new_id(),sequence=4,channel=CHANNEL,approval_id=new_id(),created_at=stamp(NOW-10),
            expires_at=stamp(NOW+10),host_platform=HOST,public_key=public,compatibility_sha256=sha256(evidence).hexdigest(),components=components)
        sig=sign_release(raw,secret,profile="test")
        manifest=verify_release(raw,sig,public,channel=CHANNEL,host_platform=HOST,clock=lambda:NOW)
        receipt_path,sig_path,key_path=(root/x for x in ("offer.json","offer.sig","offer.pub"))
        commands=[[str(cpp)],["java","-cp",str(classes),"lfc.update.NativeOfferTest"]]
        count=0;served={}
        def trial(receipt,signature,key,lane,version="0.1.0-dev.1",digest="0"*64,floor=0,now=NOW,channel=CHANNEL,host=HOST,expected=None,p256_host_key=None):
            nonlocal count
            receipt_path.write_bytes(receipt);sig_path.write_bytes(signature);key_path.write_bytes(key)
            args=[str(receipt_path),str(sig_path),str(key_path),lane,channel,host,version,digest,str(floor),str(now)]
            if p256_host_key is not None:args.append(p256_host_key)
            context=dict(lane=lane,identity=NATIVE[lane][0],platform=LANES[lane][2],channel=channel,host_platform=host,
                         installed_version=version,installed_sha256=digest,minimum_sequence=floor,clock=lambda:now)
            try:
                result=verify_receipt(receipt,signature,key,**context) if p256_host_key is None else verify_p256_receipt(receipt,signature,key,host_key_id=p256_host_key,**context)
                assert expected is not None,result
                data=result["receipt"]
                assert f"{result['status']} {data['version']} {data['sha256']} {data['sequence']}"==expected
                assert result["install_allowed"] is False
            except ReleaseError:
                assert expected is None
            for command in commands:
                result=subprocess.run([*command,*args],capture_output=True,text=True,timeout=10)
                if expected is None:assert result.returncode==2 and not result.stdout,(args,result)
                else:assert result.returncode==0 and result.stdout.strip()==expected,(args,result)
            count+=1
        for lane in NATIVE:
            receipt,signature=issue_receipt(raw,sig,evidence,secret,lane=lane,channel=CHANNEL,host_platform=HOST,profile="test",clock=lambda:NOW)
            data=decode_canonical(receipt);verify_receipt_binding(data,raw,manifest)
            wanted="update-available-test-only "+data["version"]+" "+data["sha256"]+" 4"
            trial(receipt,signature,public,lane,expected=wanted)
            trial(receipt,signature,public,lane,version=data["version"],digest=data["sha256"],expected=wanted.replace("update-available-test-only","current"))
            trial(receipt,signature,public,lane,version=data["version"]) # equivocation
            trial(receipt,signature,public,lane,version="0.1.0-dev.3")
            trial(receipt,signature,public,lane,floor=5)
            trial(receipt,signature,public,lane,now=NOW+10)
            trial(receipt,signature,public,lane,channel="bench-fixture-test")
            trial(receipt,signature,public,lane,host="linux-armv7-cpython312")
            trial(receipt,signature,public,lane,host=("linux-armv7-cpython313" if HOST=="linux-x86_64-cpython312" else "linux-x86_64-cpython312"))
            trial(receipt,signature,public,next(x for x in NATIVE if x!=lane))
            trial(receipt,bytes([signature[0]^1])+signature[1:],public,lane)
            trial(receipt,signature,bytes([public[0]^1])+public[1:],lane)
            for change in ({"install_allowed":True},{"size":0},{"sequence":"4"},{"identity":"wrong"},{"profile":"production"},
                           {"manifest_sha256":"bad"},{"name":"../bad.exe"},{"unknown":"private"}):
                altered=encode_canonical(data|change)
                trial(altered,private.sign(DOMAIN+altered),public,lane)
            # Even an authentic signer cannot bypass exact canonical grammar.
            noncanonical=receipt.replace(b"\":",b"\": ",1)
            trial(noncanonical,private.sign(DOMAIN+noncanonical),public,lane)
            companion_signature=issue_p256_signature(receipt,signature,public,raw,sig,evidence,companion,
                lane=lane,channel=CHANNEL,host_platform=HOST,profile="test",clock=lambda:NOW)
            served[lane+".offer.json"]=receipt;served[lane+".offer.p256"]=companion_signature
            def p256(payload=receipt,comp_sig=companion_signature,comp_point=point,**kwargs):
                trial(payload,comp_sig,comp_point,kwargs.pop("lane",lane),p256_host_key=kwargs.pop("host_key",host_key_id),**kwargs)
            p256(expected=wanted)
            p256(version=data["version"],digest=data["sha256"],expected=wanted.replace("update-available-test-only","current"))
            p256(version=data["version"]);p256(version="0.1.0-dev.3");p256(floor=5);p256(now=NOW+10)
            p256(channel="bench-fixture-test");p256(host="linux-armv7-cpython312")
            p256(host=("linux-armv7-cpython313" if HOST=="linux-x86_64-cpython312" else "linux-x86_64-cpython312"))
            p256(lane=next(x for x in NATIVE if x!=lane));p256(host_key="0"*64)
            p256(comp_sig=bytes([companion_signature[0]^1])+companion_signature[1:])
            p256(comp_point=public_point(ec.generate_private_key(ec.SECP256R1())))
            high=companion_signature[:32]+(ORDER-int.from_bytes(companion_signature[32:],"big")).to_bytes(32,"big")
            p256(comp_sig=high);p256(comp_sig=b"\0"*64)
            for change in ({"install_allowed":True},{"size":0},{"sequence":"4"},{"identity":"wrong"},{"profile":"production"},
                           {"manifest_sha256":"bad"},{"name":"../bad.exe"},{"unknown":"private"}):
                altered=encode_canonical(data|change)
                r,s=utils.decode_dss_signature(companion.sign(P256_DOMAIN+altered,ec.ECDSA(hashes.SHA256())))
                p256(payload=altered,comp_sig=r.to_bytes(32,"big")+min(s,ORDER-s).to_bytes(32,"big"))
            try:verify_receipt_binding(data|{"sha256":"0"*64},raw,manifest)
            except ReleaseError:pass
            else:raise AssertionError("Receipt binding mismatch accepted")
        cert,key=root/"fixture.pem",root/"fixture-key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=lfc-test-offer","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20);key.chmod(0o600)
        requests=[];tls=TlsServerPolicy(cert,key)
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                requests.append(self.path)
                m=re.fullmatch(r"/development-test/([A-Za-z0-9_.-]+)",self.path)
                if m is None or m.group(1) not in served:self.send_error(404);return
                payload=served[m.group(1)];self.send_response(200);self.send_header("Content-Length",str(len(payload)));self.end_headers();self.wfile.write(payload)
        class Server(HTTPServer):
            def get_request(self):
                conn,addr=super().get_request()
                try:conn.settimeout(3);return tls.context().wrap_socket(conn,server_side=True),addr
                except BaseException:conn.close();raise
        key_path.write_bytes(point)
        with Server(("127.0.0.1",0),Handler) as server:
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                origin=f"https://127.0.0.1:{server.server_port}"
                for lane in NATIVE:
                    requests.clear()
                    data=decode_canonical(served[lane+".offer.json"])
                    expected="update-available-test-only "+data["version"]+" "+data["sha256"]+" 4"
                    context=dict(host_key_id=host_key_id,lane=lane,identity=NATIVE[lane][0],platform=LANES[lane][2],
                        channel=CHANNEL,host_platform=HOST,installed_version="0.1.0-dev.1",installed_sha256="0"*64,clock=lambda:NOW)
                    result=check_p256_metadata(FixedTlsSource(origin,CHANNEL,TlsClientPolicy(ca_file=cert)),point,**context)
                    assert result["status"]=="update-available-test-only"
                    args=["https",origin,str(cert),str(key_path),lane,CHANNEL,HOST,"0.1.0-dev.1","0"*64,"0",str(NOW),host_key_id]
                    for command in commands:
                        result=subprocess.run([*command,*args],capture_output=True,text=True,timeout=10)
                        assert result.returncode==0 and result.stdout.strip()==expected,(args,result)
                    assert requests==[f"/development-test/{lane}{ext}" for _ in range(3) for ext in (".offer.json",".offer.p256")],requests
                    # Tampered or overlong receipt fails closed, never fetches executable bytes.
                    original=served[lane+".offer.json"];served[lane+".offer.json"]=b"x"*4097
                    for command in commands:
                        result=subprocess.run([*command,*args],capture_output=True,text=True,timeout=10)
                        assert result.returncode==2 and not result.stdout
                    served[lane+".offer.json"]=original
            finally:server.shutdown();thread.join(3)
        print("Actual fixed TLS receipt-only Python/C++/Java checks: four lanes, exact two metadata requests, oversized denial.")
        print(f"Native Ed25519 and P-256 receipt interoperability: {count} cases across Python, C++/OpenSSL and Java/JCA; no OS install.")
    return 0

if __name__=="__main__":
    from argparse import ArgumentParser
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--host-platform",choices=("linux-x86_64-cpython312","linux-armv7-cpython313"),default=HOST)
    HOST=parser.parse_args().host_platform
    raise SystemExit(main())
