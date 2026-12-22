"""Optional isolated authenticated HTTPS wake, invokes the same locked pull updater."""
from http.server import HTTPServer,BaseHTTPRequestHandler
from lfc_foundation.security import SecretValue,TlsServerPolicy
from .engine import HostUpdater


class TestSignalServer(HTTPServer):
    def __init__(self,updater,secret,tls,*,profile):
        if profile!="test" or type(updater) is not HostUpdater or type(secret) is not SecretValue or type(tls) is not TlsServerPolicy:raise ValueError("Test notification config required.")
        self.updater,self.secret=updater,secret;self.context=tls.context()
        super().__init__(("127.0.0.1",0),Handler)
    def get_request(self):
        conn,addr=super().get_request()
        try:conn.settimeout(3);return self.context.wrap_socket(conn,server_side=True),addr
        except BaseException:conn.close();raise


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def respond(self,status,result):
        body=('{"status":"'+result+'"}').encode("ascii")
        self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Cache-Control","no-store");self.send_header("Content-Length",str(len(body)));self.send_header("Connection","close");self.end_headers()
        if self.command!="HEAD":self.wfile.write(body)
        self.close_connection=True
    def do_POST(self):
        proof=self.headers.get("Authorization","")
        if self.path!="/update-check" or len(self.headers.get_all("Authorization",[]))!=1 or not proof.startswith("Bearer ") or self.headers.get("Cookie") is not None or self.headers.get("Transfer-Encoding") is not None or self.headers.get("Content-Length","0")!="0" or not 0<len(proof[7:])<=4096:
            return self.respond(403,"signal-denied")
        try:result=self.server.updater.signal(SecretValue(proof[7:].encode("ascii")),self.server.secret)
        except Exception:return self.respond(503,"unavailable")
        self.respond(403 if result=="signal-denied" else 200,result)
    def deny(self):self.respond(405,"signal-denied")
    do_GET=do_PUT=do_PATCH=do_DELETE=do_HEAD=do_OPTIONS=deny
