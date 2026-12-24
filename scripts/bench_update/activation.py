"""Connect an explicitly approved verified cache stage to the existing locked host engine.

Only synthetic runtime adapters. No server promotion, native installs or real host
commands; the local mirror holds the exact approved immutable release.
"""
from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler,HTTPServer
from pathlib import Path
from threading import Thread
import re,sys

from lfc_foundation.config import Config
from lfc_foundation.ecosystem.engine import HostUpdater,TestHostRuntime
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST,MAX_SIZE,NAME,ReleaseError
from lfc_foundation.ecosystem.transport import FixedTlsSource
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.security import TlsServerPolicy,TlsClientPolicy
from .cache import GitHubBenchCache,CHANNEL
from .reports import record_safely,release_details

HEX=re.compile(r"[a-f0-9]{64}")

@contextmanager
def staged_mirror(cache,approved_manifest,cert,key):
    if type(cache) is not GitHubBenchCache or type(approved_manifest) is not str or not HEX.fullmatch(approved_manifest):
        raise ReleaseError("Explicit exact staged manifest approval required.")
    row=cache.state()
    if row is None or row["manifest_sha256"]!=approved_manifest:raise ReleaseError("Approved staged release changed or unavailable.")
    release=cache.releases/row["release"]
    data=cache._verified(release)
    if sha256(read_artifact(release,"manifest.json",MAX_MANIFEST)).hexdigest()!=approved_manifest:raise ReleaseError("Approved manifest changed.")
    allowed={r["name"]:r["size"] for r in data["artifacts"]}
    allowed.update({"manifest.json":MAX_MANIFEST,"manifest.ed25519":64,"compatibility.json":MAX_MANIFEST})
    policy=TlsServerPolicy(Path(cert).absolute(),Path(key).absolute());tls_context=policy.context()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            prefix="/"+CHANNEL+"/"
            name=self.path[len(prefix):] if self.path.startswith(prefix) else ""
            if (self.client_address[0]!="127.0.0.1" or self.headers.get_all("Host")!=[self.server.authority] or
                any(self.headers.get(h) is not None for h in ("Authorization","Cookie","Forwarded","X-Forwarded-For","Transfer-Encoding","Range"))
                or not NAME.fullmatch(name) or name not in allowed):
                self.send_error(403);return
            try:payload=read_artifact(release,name,allowed[name])
            except (OSError,ValueError):self.send_error(404);return
            self.send_response(200);self.send_header("Content-Type","application/octet-stream");self.send_header("Content-Length",str(len(payload)))
            self.send_header("Cache-Control","no-store");self.send_header("Connection","close");self.end_headers();self.wfile.write(payload)
    class Mirror(HTTPServer):
        def get_request(self):
            peer,addr=super().get_request();peer.settimeout(4)
            try:return tls_context.wrap_socket(peer,server_side=True),addr
            except BaseException:peer.close();raise
        def handle_error(self,*args):pass
    with Mirror(("127.0.0.1",0),Handler) as server:
        server.authority=f"127.0.0.1:{server.server_port}"
        thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        try:yield FixedTlsSource("https://"+server.authority,CHANNEL,TlsClientPolicy(ca_file=Path(cert).absolute())),data
        finally:server.shutdown();thread.join(3)

class ReportingHostUpdater(HostUpdater):
    """Capture the journaled candidate inside the existing updater recovery lock."""

    recovery_seen=False
    recovered_release=None

    def _recover(self,state):
        self.recovery_seen=True
        try:
            _,manifest=self._existing(state["pending"]["candidate"])
            self.recovered_release=release_details(manifest)
        except (ReleaseError,OSError,ValueError,TypeError,KeyError):
            # The recovery itself must not depend on report metadata.
            self.recovered_release=None
        return super()._recover(state)

def activate_cached(cache,approved_manifest,host_root,runtime,cert,key):
    """Exact local approval selects an immutable stage then uses HostUpdater lock.

    Return the observed redacted status. The caller owns the disposable runtime
    lifecycle; this does not install a service manager or authorize actual deployment.
    """
    if not isinstance(runtime,TestHostRuntime):raise ReleaseError("Explicit synthetic runtime required.")
    attempted=None
    try:
        with staged_mirror(cache,approved_manifest,cert,key) as (source,manifest):
            attempted=release_details(manifest)
            from .rollback_rehearsal import RehearsalRuntime
            adapter=RehearsalRuntime(runtime,cache,host_root)
            updater=ReportingHostUpdater(Config(profile="test"),host_root,source,cache.key,CHANNEL,cache.host,adapter,clock=cache.clock)
            result=updater.poll_once()
            if updater.recovery_seen:attempted=updater.recovered_release
            elif result=="manual-recovery-required":attempted=None
            status=updater.report()
    except (ReleaseError,OSError,ValueError):
        if type(cache) is GitHubBenchCache:
            if not record_safely(cache.root/"reports","host-updater",cache.host,"activation-error",attempted):
                print("Local activation report unavailable.",file=sys.stderr)
        raise
    # Report the attempted signed version even if the current release rolled back.
    # Report failure cannot change the observed updater outcome.
    if not record_safely(cache.root/"reports","host-updater",cache.host,result,attempted):
        print("Local activation report unavailable.",file=sys.stderr)
    return result,status
