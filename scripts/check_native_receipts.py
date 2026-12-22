"""Generate real disposable Ed25519 receipts and verify them in Python/C++/Java."""
from datetime import datetime,timezone
from hashlib import sha256
from pathlib import Path
import subprocess,tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lfc_foundation.security import SecretValue
from lfc_foundation.values import new_id,format_timestamp,encode_canonical,decode_canonical
from lfc_foundation.ecosystem.manifest import LANES,NATIVE,build_release,sign_release,verify_release,compatibility_evidence,ReleaseError
from lfc_foundation.ecosystem.native_receipt import DOMAIN,issue_receipt,verify_receipt,verify_receipt_binding

ROOT=Path(__file__).resolve().parents[1]
CHANNEL="development-test";HOST="linux-x86_64-cpython312";NOW=1797960000


def main():
    with tempfile.TemporaryDirectory(prefix="lfc-receipt-cross-language-") as temp:
        root=Path(temp);cpp=root/"verify";classes=root/"classes";classes.mkdir()
        subprocess.run(["g++","-std=c++20","-Wall","-Wextra","-Werror","-pedantic","-I",str(ROOT/"native/windows"),
            str(ROOT/"native/windows/update_receipt.cpp"),str(ROOT/"tests/native/windows/update_receipt_test.cpp"),"-lcrypto","-o",str(cpp)],check=True,timeout=90)
        subprocess.run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-source","8","-target","8","-Xlint:all,-options","-Werror","-d",str(classes),
            str(ROOT/"native/android/lfc/update/NativeOffer.java"),str(ROOT/"tests/native/android/lfc/update/NativeOfferTest.java")],check=True,timeout=60)
        private=Ed25519PrivateKey.generate();public=private.public_key().public_bytes_raw();secret=SecretValue(private.private_bytes_raw())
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
        count=0
        def trial(receipt,signature,key,lane,version="0.1.0-dev.1",digest="0"*64,floor=0,now=NOW,channel=CHANNEL,host=HOST,expected=None):
            nonlocal count
            receipt_path.write_bytes(receipt);sig_path.write_bytes(signature);key_path.write_bytes(key)
            args=[str(receipt_path),str(sig_path),str(key_path),lane,channel,host,version,digest,str(floor),str(now)]
            context=dict(lane=lane,identity=NATIVE[lane][0],platform=LANES[lane][2],channel=channel,host_platform=host,
                         installed_version=version,installed_sha256=digest,minimum_sequence=floor,clock=lambda:now)
            try:
                result=verify_receipt(receipt,signature,key,**context)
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
            try:verify_receipt_binding(data|{"sha256":"0"*64},raw,manifest)
            except ReleaseError:pass
            else:raise AssertionError("Receipt binding mismatch accepted")
        print(f"Native test receipt interoperability: {count} cases across Python, C++/OpenSSL and Java/JCA; no OS install.")
    return 0

if __name__=="__main__":raise SystemExit(main())
