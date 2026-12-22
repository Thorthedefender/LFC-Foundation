"""Actual signed Windows EXE stages using real portable HTTPS and private test storage."""
from pathlib import Path
from hashlib import sha256
from http.server import HTTPServer,BaseHTTPRequestHandler
from threading import Thread
from argparse import ArgumentParser
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
import json,ssl,subprocess,tempfile,time,shutil

ROOT=Path(__file__).resolve().parents[1]

def run(cohort,source=None,lanes=("staff-windows","owner-windows")):
    source=source or ROOT/"native/windows"
    with tempfile.TemporaryDirectory(prefix="lfc-native-stage-") as temp:
        root=Path(temp);binary=root/"verify"
        for name in ("update_curl.cpp","update_curl.hpp"):
            shutil.copyfile(ROOT/"native/windows"/name,root/name)
        for name in ("update_receipt_test.cpp","test_stage_store.hpp"):
            shutil.copyfile(ROOT/"tests/native/windows"/name,root/name)
        subprocess.run(["g++","-std=c++20","-Wall","-Wextra","-Werror","-pedantic","-I",str(source),"-I",str(root),
            *[str(source/name) for name in ("update_receipt.cpp","update_source.cpp","update_stage.cpp")],str(root/"update_curl.cpp"),
            str(root/"update_receipt_test.cpp"),"-lcrypto","-lcurl","-o",str(binary)],check=True,timeout=120)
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
                for lane in lanes:
                    row=json.loads((cohort/(lane+".offer.json")).read_bytes());name=row["name"]
                    served.update({lane+suffix:(cohort/(lane+suffix)).read_bytes() for suffix in (".offer.json",".offer.p256")})
                    served[name]=(cohort/name).read_bytes()
                    assert subprocess.run([str(binary),"pe",str(cohort/name)]).returncode==0
                    stage=root/lane;stage.mkdir(mode=0o700)
                    base=[str(binary),"stage",origin,str(cert),str(point),lane,row["channel"],row["host_platform"]]
                    def check(version,digest,path=stage):
                        return subprocess.run([*base,version,digest,str(row["sequence"]),str(int(time.time())),host_key,str(path)],capture_output=True,text=True,timeout=30)
                    requests.clear()
                    expired=subprocess.run([*base,"0.1.0-dev.0","0"*64,str(row["sequence"]),str(row["expires_epoch"]),host_key,str(stage)],capture_output=True,text=True,timeout=30)
                    assert expired.returncode==2 and not any(path.endswith(".exe") for path in requests)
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
                    linked=root/(lane+"-linked");linked.mkdir(mode=0o700)
                    (linked/staged.parent.name).symlink_to(staged.parent,target_is_directory=True)
                    requests.clear();assert check("0.1.0-dev.0","0"*64,linked).returncode==2
                    assert not any(path.endswith(".exe") for path in requests)
                    file_link=root/(lane+"-file-link");file_link.mkdir(mode=0o700)
                    (file_link/staged.parent.name).mkdir(mode=0o700)
                    (file_link/staged.parent.name/name).symlink_to(staged)
                    requests.clear();assert check("0.1.0-dev.0","0"*64,file_link).returncode==2
                    assert not any(path.endswith(".exe") for path in requests)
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
                    assert not any(path.endswith(".exe") for path in requests)
                    # Even an authenticated fixture signer cannot bypass PE
                    # architecture/byte validation. Do not reuse official test keys.
                    invalid=bytearray(original);offset=int.from_bytes(invalid[0x3c:0x40],"little");invalid[offset+4:offset+6]=b"\x4c\x01";invalid=bytes(invalid)
                    malformed=dict(row,size=len(invalid),sha256=sha256(invalid).hexdigest())
                    payload=json.dumps(malformed,sort_keys=True,separators=(",",":")).encode()
                    signer=ec.generate_private_key(ec.SECP256R1())
                    r,s=utils.decode_dss_signature(signer.sign(b"LFC-Ecosystem/native-offer-p256/v1\0"+payload,ec.ECDSA(hashes.SHA256())))
                    order=int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",16)
                    fake_point=root/(lane+"-fake-point.bin");fake_point.write_bytes(signer.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint))
                    original_receipt,original_signature=served[lane+".offer.json"],served[lane+".offer.p256"]
                    served[lane+".offer.json"]=payload;served[lane+".offer.p256"]=r.to_bytes(32,"big")+min(s,order-s).to_bytes(32,"big");served[name]=invalid
                    altered=base.copy();altered[4]=str(fake_point)
                    result=subprocess.run([*altered,"0.1.0-dev.0","0"*64,str(row["sequence"]),str(int(time.time())),host_key,str(bad)],capture_output=True,text=True,timeout=30)
                    assert result.returncode==2 and not list(bad.iterdir()),result
                    wrong_name=dict(row,name=("lfc-owner-windows-" if lane=="staff-windows" else "lfc-windows-")+row["version"]+".exe")
                    payload=json.dumps(wrong_name,sort_keys=True,separators=(",",":")).encode()
                    r,s=utils.decode_dss_signature(signer.sign(b"LFC-Ecosystem/native-offer-p256/v1\0"+payload,ec.ECDSA(hashes.SHA256())))
                    served[lane+".offer.json"]=payload;served[lane+".offer.p256"]=r.to_bytes(32,"big")+min(s,order-s).to_bytes(32,"big")
                    requests.clear()
                    result=subprocess.run([*altered,"0.1.0-dev.0","0"*64,str(row["sequence"]),str(int(time.time())),host_key,str(bad)],capture_output=True,text=True,timeout=30)
                    assert result.returncode==2 and not any(path.endswith(".exe") for path in requests)
                    served[lane+".offer.json"]=original_receipt;served[lane+".offer.p256"]=original_signature;served[name]=original
                    wrong="owner-windows" if lane=="staff-windows" else "staff-windows"
                    for suffix in (".offer.json",".offer.p256"):served[lane+suffix]=(cohort/(wrong+suffix)).read_bytes()
                    requests.clear();assert check("0.1.0-dev.0","0"*64,bad).returncode==2
                    assert not any(path.endswith(".exe") for path in requests)
                print("Actual receipt-bound Windows staged EXE checks for "+", ".join(lanes)+": exact bytes, no-op, immutable repeat, tamper/truncation/oversize/wrong-lane denial; no install.")
            finally:server.shutdown();thread.join(3)
if __name__=="__main__":
    parser=ArgumentParser(description=__doc__);parser.add_argument("cohort",type=Path);parser.add_argument("--native-source",type=Path);parser.add_argument("--lane",choices=("staff-windows","owner-windows"));args=parser.parse_args();run(args.cohort.absolute(),args.native_source.absolute() if args.native_source else None,(args.lane,) if args.lane else ("staff-windows","owner-windows"))
