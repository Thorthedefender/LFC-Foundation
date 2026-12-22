"""Run actual signed cohort diagnostic packages and isolated update adapter; no deployment."""
from argparse import ArgumentParser
from http.server import HTTPServer,BaseHTTPRequestHandler
from pathlib import Path
from threading import Thread
import json,re,subprocess,tempfile,sys,shutil
from datetime import datetime,timezone,timedelta
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from build import ROOT
from bench_preflight import probe
from lfc_foundation.config import Config
from lfc_foundation.security import TlsClientPolicy,TlsServerPolicy,SecretValue
from lfc_foundation.values import new_id,format_timestamp,encode_canonical
from lfc_foundation.ecosystem.manifest import verify_release,verify_compatibility,verify_artifacts,sign_release,MAX_MANIFEST,ReleaseError
from hashlib import sha256
from lfc_foundation.ecosystem.transport import FixedTlsSource
from lfc_foundation.ecosystem.engine import HostUpdater
from lfc_foundation.ecosystem.bench import DiagnosticBenchRuntime
from lfc_foundation.release.artifacts import read_artifact


def run(release,public_file,host,channel,exercise_rollback=False):
    release=release.absolute();public=public_file.read_bytes()
    data=verify_release(read_artifact(release,"manifest.json",MAX_MANIFEST),read_artifact(release,"manifest.ed25519",64),public,channel=channel,host_platform=host)
    verify_compatibility(read_artifact(release,"compatibility.json",MAX_MANIFEST),data);verify_artifacts(release,data)
    report=probe(Path.cwd())
    if report["candidate_host_platform"]!=host or not report["python_312"]:raise ValueError("Actual test host architecture/ABI mismatch")
    with tempfile.TemporaryDirectory(prefix="lfc-cohort-diagnostics-") as temp:
        root=Path(temp);cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=lfc-test-bench","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20);key.chmod(0o600)
        served=[release]
        if exercise_rollback:
            # Both locally re-signed test sequences contain identical verified real artifacts.
            # Version-changing failure is covered separately by the disposable worker test.
            private=Ed25519PrivateKey.generate();public=private.public_key().public_bytes_raw();key_secret=SecretValue(private.private_bytes_raw())
            staged=[];now=datetime.now(timezone.utc).replace(microsecond=0)
            for seq in (1,2):
                directory=root/("signed-"+str(seq));directory.mkdir(mode=0o700)
                for artifact in data["artifacts"]:shutil.copyfile(release/artifact["name"],directory/artifact["name"])
                shutil.copyfile(release/"compatibility.json",directory/"compatibility.json")
                manifest={**data,"key_id":sha256(public).hexdigest(),"sequence":seq,"release_id":new_id(),"approval_id":new_id(),"created_at":format_timestamp(now),"expires_at":format_timestamp(now+timedelta(minutes=10))}
                canonical=encode_canonical(manifest);(directory/"manifest.json").write_bytes(canonical);(directory/"manifest.ed25519").write_bytes(sign_release(canonical,key_secret,profile="test"));staged.append(directory)
            served[0]=staged[0]
        allowed={"manifest.json","manifest.ed25519","compatibility.json"}|{r["name"] for r in data["artifacts"]}
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                m=re.fullmatch("/"+channel+r"/([A-Za-z0-9_.-]+)",self.path)
                if m is None or m.group(1) not in allowed:self.send_error(404);return
                raw=read_artifact(served[0],m.group(1));self.send_response(200);self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
        class Server(HTTPServer):
            def get_request(self):
                conn,addr=super().get_request();conn.settimeout(3)
                try:return self.context.wrap_socket(conn,server_side=True),addr
                except BaseException:conn.close();raise
        with Server(("127.0.0.1",0),Handler) as server:
            server.context=TlsServerPolicy(cert,key).context()
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            runtime=DiagnosticBenchRuntime(root/"runtime",cert,key)
            try:
                runtime.setup_fresh(release)
                source=FixedTlsSource(f"https://127.0.0.1:{server.server_port}",channel,TlsClientPolicy(ca_file=cert))
                updater=HostUpdater(Config(profile="test"),root/"host",source,public,channel,host,runtime)
                result=updater.poll_once()
                if result!="activated":raise RuntimeError("Actual cohort activation: "+result)
                if updater.poll_once()!="current":raise RuntimeError("Actual health/no-op failed")
                rollback="not-exercised"
                if exercise_rollback:
                    prior=updater.state()["current"];served[0]=staged[1];activate=runtime.activate
                    def fail_after_activation(path):
                        activate(path)
                        if path.name.startswith("r-0000000002"):raise ReleaseError("Injected test post-start failure.")
                    runtime.activate=fail_after_activation
                    rollback=updater.poll_once()
                    if rollback!="rollback-verified" or updater.state()["current"]!=prior or updater.poll_once()!="replay-denied":raise RuntimeError("Actual cohort rollback failed.")
                print(json.dumps({"status":"isolated-cohort-diagnostics-passed","rollback":rollback,"release_id":data["release_id"],"host":report,"services":runtime.report(),"native_install":False},indent=2))
            finally:runtime.stop();server.shutdown();thread.join(3)

if __name__=="__main__":
    p=ArgumentParser(description=__doc__);p.add_argument("--release",type=Path,required=True);p.add_argument("--trusted-test-public-key",type=Path,required=True);p.add_argument("--host-platform",required=True);p.add_argument("--channel",required=True);p.add_argument("--exercise-rollback",action="store_true")
    a=p.parse_args();run(a.release,a.trusted_test_public_key,a.host_platform,a.channel,a.exercise_rollback)
