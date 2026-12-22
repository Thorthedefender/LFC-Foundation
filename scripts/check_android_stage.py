"""Actual exact signed APK stage in isolated local Android Java portable fixture."""
from pathlib import Path
from hashlib import sha256
from http.server import HTTPServer,BaseHTTPRequestHandler
from threading import Thread
from argparse import ArgumentParser
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
import json,ssl,subprocess,tempfile,time

ROOT=Path(__file__).resolve().parents[1]

def run(cohort,sdk=None):
    with tempfile.TemporaryDirectory(prefix="lfc-native-stage-") as temp:
        root=Path(temp);classes=root/"classes";classes.mkdir()
        if sdk is not None:
            android=root/"android";android.mkdir()
            subprocess.run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-source","8","-target","8","-Xlint:all,-options","-Werror",
                "-bootclasspath",str(sdk/"platforms/android-35/android.jar"),"-d",str(android),
                str(ROOT/"native/android/lfc/bench/BenchProfile.java"),*map(str,(ROOT/"native/android/lfc/update").glob("*.java"))],check=True,timeout=60)
        subprocess.run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-source","8","-target","8","-Xlint:all,-options","-Werror","-d",str(classes),
            str(ROOT/"native/android/lfc/bench/BenchProfile.java"),*map(str,(ROOT/"native/android/lfc/update").glob("*.java")),str(ROOT/"tests/native/android/lfc/update/NativeStageTest.java")],check=True,timeout=60)
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=lfc-stage-fixture","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20);key.chmod(0o600)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(cert,key)
        requests=[];served={};cut=[None]
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                requests.append(self.path);name=self.path.removeprefix("/development-test/")
                if not self.path.startswith("/development-test/") or name not in served:self.send_error(404);return
                raw=served[name];self.send_response(200);self.send_header("Content-Length",str(len(raw)));self.end_headers()
                try:self.wfile.write(raw[:len(raw)//2] if cut[0]==name else raw)
                except (BrokenPipeError,ConnectionResetError,ssl.SSLError):pass
        class Server(HTTPServer):
            def get_request(self):
                conn,addr=super().get_request()
                try:conn.settimeout(3);return ctx.wrap_socket(conn,server_side=True),addr
                except BaseException:conn.close();raise
        point=cohort/"native-p256-test-public-key.bin";host_key=sha256((cohort/"test-public-key.bin").read_bytes()).hexdigest()
        with Server(("127.0.0.1",0),Handler) as server:
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                origin=f"https://127.0.0.1:{server.server_port}"
                for lane in ("attendee-staff-android","owner-android"):
                    row=json.loads((cohort/(lane+".offer.json")).read_bytes());name=row["name"]
                    served.update({lane+suffix:(cohort/(lane+suffix)).read_bytes() for suffix in (".offer.json",".offer.p256")})
                    served[name]=(cohort/name).read_bytes()
                    stage=root/lane;stage.mkdir(mode=0o700)
                    base=["java","-cp",str(classes),"lfc.update.NativeStageTest",origin,str(cert),str(point),host_key,lane,row["channel"],row["host_platform"]]
                    def check(version,digest,path=stage):
                        return subprocess.run([*base,version,digest,str(row["sequence"]),str(int(time.time())),str(path)],capture_output=True,text=True,timeout=30)
                    requests.clear();result=check(row["version"],row["sha256"])
                    assert result.returncode==0 and "current-no-stage" in result.stdout
                    assert requests==[f"/development-test/{lane}.offer.json",f"/development-test/{lane}.offer.p256"]
                    assert not list(stage.iterdir())
                    requests.clear();result=check("0.1.0-dev.0","0"*64)
                    assert result.returncode==0 and "verified-test-staging-only" in result.stdout,result
                    assert requests==[f"/development-test/{lane}.offer.json",f"/development-test/{lane}.offer.p256",f"/development-test/{name}"]
                    staged=next(stage.rglob(name));assert staged.read_bytes()==served[name]
                    requests.clear();assert check("0.1.0-dev.0","0"*64).stdout.startswith("already-verified-test-staging")
                    assert requests==[f"/development-test/{lane}.offer.json",f"/development-test/{lane}.offer.p256"]
                    staged.write_bytes(b"corrupt")
                    assert check("0.1.0-dev.0","0"*64).returncode==2 and staged.read_bytes()==b"corrupt"
                    bad=root/(lane+"-bad");bad.mkdir(mode=0o700);original=served[name]
                    served[name]=b"x"+original[1:]
                    assert check("0.1.0-dev.0","0"*64,bad).returncode==2 and not list(bad.iterdir())
                    served[name]=original;cut[0]=name
                    assert check("0.1.0-dev.0","0"*64,bad).returncode==2 and not list(bad.iterdir())
                    cut[0]=None
                    served[name]=original+b"x"
                    assert check("0.1.0-dev.0","0"*64,bad).returncode==2 and not list(bad.iterdir())
                    served[name]=original
                    # Wrong private root is denied before an artifact transfer.
                    exposed=root/(lane+"-exposed");exposed.mkdir(mode=0o755)
                    requests.clear();assert check("0.1.0-dev.0","0"*64,exposed).returncode==2
                    assert not any(path.endswith(".apk") for path in requests)
                    # Even an authenticated fixture signer cannot bypass APK
                    # structure/byte validation. Do not reuse official test keys.
                    invalid=b"synthetic non-APK payload"
                    malformed=dict(row,size=len(invalid),sha256=sha256(invalid).hexdigest())
                    payload=json.dumps(malformed,sort_keys=True,separators=(",",":")).encode()
                    signer=ec.generate_private_key(ec.SECP256R1())
                    r,s=utils.decode_dss_signature(signer.sign(b"LFC-Ecosystem/native-offer-p256/v1\0"+payload,ec.ECDSA(hashes.SHA256())))
                    order=int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",16)
                    fake_point=root/(lane+"-fake-point.bin");fake_point.write_bytes(signer.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint))
                    original_receipt,original_signature=served[lane+".offer.json"],served[lane+".offer.p256"]
                    served[lane+".offer.json"]=payload;served[lane+".offer.p256"]=r.to_bytes(32,"big")+min(s,order-s).to_bytes(32,"big");served[name]=invalid
                    altered=base.copy();altered[6]=str(fake_point)
                    result=subprocess.run([*altered,"0.1.0-dev.0","0"*64,str(row["sequence"]),str(int(time.time())),str(bad)],capture_output=True,text=True,timeout=30)
                    assert result.returncode==2 and not list(bad.iterdir()),result
                    served[lane+".offer.json"]=original_receipt;served[lane+".offer.p256"]=original_signature;served[name]=original
                    wrong="owner-android" if lane=="attendee-staff-android" else "attendee-staff-android"
                    for suffix in (".offer.json",".offer.p256"):served[lane+suffix]=(cohort/(wrong+suffix)).read_bytes()
                    requests.clear();assert check("0.1.0-dev.0","0"*64,bad).returncode==2
                    assert not any(path.endswith(".apk") for path in requests)
                print("Actual receipt-bound Android staged APK checks for both lanes: exact bytes, no-op, immutable repeat, tamper/truncation/oversize/wrong-lane denial; no install.")
            finally:server.shutdown();thread.join(3)
if __name__=="__main__":
    parser=ArgumentParser(description=__doc__);parser.add_argument("cohort",type=Path);parser.add_argument("--sdk",type=Path,help="Also compile shared sources against actual Android API35 bootclasspath.");a=parser.parse_args();run(a.cohort.absolute(),a.sdk.absolute() if a.sdk else None)
