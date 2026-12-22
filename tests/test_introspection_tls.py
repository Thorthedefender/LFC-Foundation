"""Actual local TLS 1.3; ephemeral certificate/key never committed."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

from lfc_foundation.identity import HttpsIntrospectionClient, IdentityError

TOKEN="synthetic-loopback-access"
CREDENTIAL="synthetic-loopback-service"


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_POST(self):
        self.server.requests+=1
        length=int(self.headers.get("Content-Length","0"))
        form=parse_qs(self.rfile.read(length).decode("ascii"))
        valid=(self.headers.get("Authorization")=="Bearer "+CREDENTIAL and
               self.headers.get("Content-Type")=="application/x-www-form-urlencoded" and
               form.get("token_type_hint")==["access_token"])
        data={"active":valid and form.get("token")==[TOKEN]}
        value=json.dumps(data,separators=(",",":")).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(value)))
        self.end_headers();self.wfile.write(value)


class ActualTlsTests(unittest.TestCase):
    def test_verified_local_tls_and_untrusted_rejection(self):
        with tempfile.TemporaryDirectory(prefix="lfc-tls-fixture-") as d:
            root=Path(d);cert=root/"cert.pem";key=root/"key.pem";empty=root/"empty-ca-dir";empty.mkdir()
            result=subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes",
                "-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-loopback",
                "-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],
                capture_output=True,timeout=20)
            if result.returncode!=0:
                self.fail("Ephemeral TLS fixture certificate generation failed.")
            with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server:
                server.requests=0
                context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.minimum_version=ssl.TLSVersion.TLSv1_3
                context.load_cert_chain(cert,key)
                server.socket=context.wrap_socket(server.socket,server_side=True)
                thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                try:
                    client=HttpsIntrospectionClient(f"https://127.0.0.1:{server.server_port}/introspect",lambda:CREDENTIAL,timeout=3)
                    # Default verify must refuse a newly generated untrusted certificate.
                    with self.assertRaises(IdentityError):client.inspect(TOKEN)
                    self.assertEqual(server.requests,0)
                    # Temporary trust of the ephemeral CA only; certificate/hostname checks remain enabled.
                    with patch.dict(os.environ,{"SSL_CERT_FILE":str(cert),"SSL_CERT_DIR":str(empty)}):
                        self.assertEqual(client.inspect(TOKEN),{"active":True})
                        self.assertEqual(client.inspect("synthetic-other"),{"active":False})
                    self.assertEqual(server.requests,2)
                finally:
                    server.shutdown();thread.join(3)
