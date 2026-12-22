"""Cross-language signed native Windows profiles and actual isolated TLS with no external connection."""
from base64 import b64encode,b64decode
from datetime import datetime,timezone,timedelta
from hashlib import sha256
from http.server import HTTPServer,BaseHTTPRequestHandler
from ipaddress import IPv4Address
from pathlib import Path
from threading import Thread
import subprocess,tempfile,ssl,time,sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.x509.oid import NameOID
from lfc_foundation.config import Config
from lfc_foundation.values import new_id,encode_canonical,decode_canonical
from lfc_foundation.ecosystem.lan_profile import issue,verify,DOMAIN

ROOT=Path(__file__).resolve().parents[1]
def make_cert(host):
    now=datetime.now(timezone.utc);key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Disposable LFC bench test")])
    cert=(x509.CertificateBuilder().issuer_name(name).subject_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=2))
        .not_valid_after(now+timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(IPv4Address(host))]),critical=False).sign(key,hashes.SHA256()))
    return cert,key
def pin(cert):
    return "sha256//"+b64encode(sha256(cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
def main():
    with tempfile.TemporaryDirectory(prefix="lfc-windows-bench-") as tmp:
        root=Path(tmp);cpp=root/"bench-test"
        src=ROOT/"native/windows"
        subprocess.run(["g++","-std=c++20","-Wall","-Wextra","-Werror","-pedantic","-I",str(src),
                        *[str(src/(name+".cpp")) for name in ("bench_profile","bench_profile_openssl","bench_routes","bench_tls","bench_tls_curl")],
                        str(ROOT/"tests/native/windows/bench_profile_test.cpp"),"-lcrypto","-lcurl","-o",str(cpp)],check=True,timeout=120)
        file=root/"profile.json";now=int(time.time())
        cert,key=make_cert("192.168.1.25");der=cert.public_bytes(serialization.Encoding.DER)
        org,event,device=(new_id() for _ in range(3));count=0
        def trial(raw,audience,fp,clock,expected):
            nonlocal count
            count+=1;file.write_bytes(raw)
            try:row,_=verify(raw,audience=audience,expected_fingerprint=fp,now=clock);assert expected,row
            except ValueError:assert not expected
            p=subprocess.run([str(cpp),"profile",str(file),audience,fp,str(clock)],capture_output=True,text=True,timeout=5)
            if expected:assert p.returncode==0 and p.stdout.strip()==f"192.168.1.25 {org} {event} {device} {pin(cert)}",p
            else:assert p.returncode==2 and not p.stdout,p
        def resign(raw,change):
            envelope=decode_canonical(raw);row=decode_canonical(b64decode(envelope["payload"]));change(row)
            payload=encode_canonical(row)
            envelope["payload"]=b64encode(payload).decode();envelope["signature"]=b64encode(key.sign(DOMAIN+payload,padding.PKCS1v15(),hashes.SHA256())).decode()
            return encode_canonical(envelope)
        for audience,ports in [("staff-windows",{"port_console":1234,"port_logistics":1235,"port_offline":1236}),("owner-windows",{"port_owner":1237})]:
            raw,fp=issue(Config(profile="test"),audience=audience,org=org,event=event,device=device,ports=ports,
                 fixture_epoch=now-100,issued_epoch=now,expires_epoch=now+60,certificate_der=der,key=key)
            trial(raw,audience,fp,now,True)
            trial(raw,audience,fp,now+59,True)
            trial(raw,audience,fp,now+60,False)
            trial(raw,audience,fp,now-1,False)
            trial(raw,audience,"0"*64,now,False)
            trial(raw,"owner-windows" if audience=="staff-windows" else "staff-windows",fp,now,False)
            trial(raw+b"\n",audience,fp,now,False)
            row=decode_canonical(raw);sig=bytearray(b64decode(row["signature"]));sig[0]^=1;row["signature"]=b64encode(sig).decode()
            trial(encode_canonical(row),audience,fp,now,False)
            for field,value in [("host","192.168.1.26"),("host","127.0.0.1"),("device","bad"),("profile","production"),("schema_version",2),
                                ("expires_epoch",now+1801),("badge_key","0"*64),("port_attendee",1238),("ca_sha256","0"*64)]:
                trial(resign(raw,lambda row:row.update({field:value})),audience,fp,now,False)
            trial(resign(raw,lambda row:row.update({"extra":"x"})),audience,fp,now,False)
        # Actual TLS primitive: exact disposable loopback cert, SPKI pin, TLS1.3, no proxy.
        local,local_key=make_cert("127.0.0.1");wrong,_=make_cert("127.0.0.1")
        local_der=root/"local.der";local_der.write_bytes(local.public_bytes(serialization.Encoding.DER))
        wrong_der=root/"wrong.der";wrong_der.write_bytes(wrong.public_bytes(serialization.Encoding.DER))
        cert_file=root/"server.pem";cert_file.write_bytes(local.public_bytes(serialization.Encoding.PEM))
        key_file=root/"key.pem";key_file.write_bytes(local_key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()));key_file.chmod(0o600)
        seen=[]
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_POST(self):
                seen.append((self.path,self.headers.get("Authorization"),self.rfile.read(int(self.headers.get("Content-Length")))))
                if self.path=="/redirect":
                    self.send_response(302);self.send_header("Location","/must-not-follow");self.send_header("Content-Length","0");self.end_headers();return
                response=b'{"ok":true}'
                self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(response)));self.end_headers();self.wfile.write(response)
        class TestServer(HTTPServer):
            def handle_error(self,request,address):
                if not isinstance(sys.exception(),(BrokenPipeError,ConnectionResetError,ssl.SSLError)):
                    super().handle_error(request,address)
        with TestServer(("127.0.0.1",0),Handler) as server:
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(cert_file,key_file);server.socket=ctx.wrap_socket(server.socket,server_side=True)
            t=Thread(target=server.serve_forever,daemon=True);t.start()
            try:
                origin=f"https://127.0.0.1:{server.server_port}"
                def call(der,spki,path,ok,host=origin):
                    nonlocal count
                    count+=1
                    p=subprocess.run([str(cpp),"tls",str(der),spki,host,path,"synthetic-proof"],capture_output=True,text=True,timeout=10)
                    assert (p.returncode==0 and p.stdout.strip()=='{"ok":true}') if ok else (p.returncode==2 and not p.stdout),p
                call(local_der,"auto","/ok",True)
                before=len(seen)
                call(wrong_der,"auto","/ok",False)
                call(local_der,pin(wrong),"/ok",False)
                call(local_der,"auto","/ok",False,origin.replace("127.0.0.1","localhost"))
                assert len(seen)==before
                call(local_der,"auto","/redirect",False)
                assert seen==[("/ok","Bearer synthetic-proof",b"{}"),("/redirect","Bearer synthetic-proof",b"{}")],seen
            finally:server.shutdown();t.join(3)
        print(f"{count} real Python/C++ native profile and TLS trials passed; wrong CA, SPKI, SAN and redirect denied without credential delivery.")
if __name__=="__main__":main()
