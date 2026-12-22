"""Real disposable updater activation before native bench; scoped read-only journal.

The diagnostic processes are stopped before the connected fixture starts. The
journal describes a committed test release, never current LAN service health.
"""
from pathlib import Path
from http.server import HTTPServer,BaseHTTPRequestHandler
from threading import Thread
import secrets
from lfc_foundation.config import Config
from lfc_foundation.security import SecretValue,TlsServerPolicy,TlsClientPolicy
from lfc_foundation.release.artifacts import read_artifact,ReleaseError
from lfc_foundation.ecosystem.engine import HostUpdater,write_new
from lfc_foundation.ecosystem.bench import DiagnosticBenchRuntime
from lfc_foundation.ecosystem.transport import FixedTlsSource
from lfc_foundation.ecosystem.status_server import TestStatusServer
from lfc_foundation.values import encode_canonical

CHANNEL="development-test"
HOST="linux-armv7-cpython313"


class Source(HTTPServer):
    def __init__(self,cohort,release,tls):
        self.root=Path(cohort).absolute()
        self.allowed={r["name"] for r in release["artifacts"]}|{"manifest.json","manifest.ed25519","compatibility.json"}
        self.context=tls.context()
        super().__init__(("127.0.0.1",0),SourceHandler)

    def get_request(self):
        connection,address=super().get_request()
        try:
            connection.settimeout(3)
            return self.context.wrap_socket(connection,server_side=True),address
        except BaseException:
            connection.close();raise


class SourceHandler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        prefix="/"+CHANNEL+"/"
        if not self.path.startswith(prefix) or self.path[len(prefix):] not in self.server.allowed:
            self.send_error(404);return
        if self.headers.get("Cookie") is not None or self.headers.get("Authorization") is not None:
            self.send_error(403);return
        try:raw=read_artifact(self.server.root,self.path[len(prefix):])
        except (ValueError,OSError):self.send_error(503);return
        self.send_response(200);self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)


def activate_diagnostic(work,cohort,release,make_cert):
    """Activate exact signed release locally in temporary, empty diagnostic stores."""
    root=Path(work)/"updater-status";root.mkdir(mode=0o700)
    _,_,ca,key=make_cert(root,"127.0.0.1")
    tls=TlsServerPolicy(ca,key)
    public=read_artifact(Path(cohort),"test-public-key.bin",32)
    with Source(cohort,release,tls) as source:
        thread=Thread(target=source.serve_forever,daemon=True);thread.start()
        runtime=DiagnosticBenchRuntime(root/"diagnostic-runtime",ca,key)
        try:
            runtime.setup_fresh(cohort)
            reader=FixedTlsSource(f"https://127.0.0.1:{source.server_port}",CHANNEL,TlsClientPolicy(ca_file=ca))
            updater=HostUpdater(Config(profile="test"),root/"host",reader,public,CHANNEL,HOST,runtime)
            if updater.poll_once()!="activated" or updater.poll_once()!="current":
                raise ReleaseError("Initial isolated signed diagnostic activation failed.")
            report=updater.report()
            if (report["status"]!="available" or report["host_platform"]!=HOST or
                report["journal_result"]!="activated" or report["live_health_verified"] is not False or
                report["current"]["release_id"]!=release["release_id"]):
                raise ReleaseError("Diagnostic journal mismatch.")
            return updater,root,ca,tls
        finally:
            runtime.stop();source.shutdown();thread.join(3)


def serve_status(cleanup,prepared,org,event):
    """Only a dedicated loopback scoped read proof, never updater trigger/activation."""
    updater,root,ca,tls=prepared
    proof=SecretValue(secrets.token_urlsafe(32).encode())
    write_new(root/"host-read-proof.txt",proof.reveal_bytes())
    server=cleanup.enter_context(TestStatusServer(updater,proof,tls,org,event,profile="test"))
    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
    def stop():server.shutdown();thread.join(3)
    cleanup.callback(stop)
    result=root/"status.json"
    write_new(result,encode_canonical({"org_id":org,"event_id":event,"ca_file":ca.name,
                                     "origin":f"https://127.0.0.1:{server.server_port}","read_proof":"host-read-proof.txt"}))
    return result
