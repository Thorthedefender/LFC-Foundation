"""Actual signed disposable profile, desktop/mobile browser and queued check.

No LAN or real GitHub calls. The normal watcher is not started; the only
mutating browser action queues the existing signed-profile local mailbox.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from hashlib import sha256
import json,subprocess,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from bench_profile import load_profile
from profile_dashboard import Dashboard,ProfileController
from bench_update.cache import GitHubBenchCache
from bench_update.local_bootstrap import initialize_local
from bench_update.reports import BenchReportLog,release_details
from bench_update.operator_status import _locked
from lfc_foundation.ecosystem.manifest import parse_release
from bench_update.operator_status import read_status
from local_bootstrap_integration import Offline
from test_ci_gate import POLICY
from lfc_foundation.values import encode_canonical
from playwright.sync_api import sync_playwright,expect

HOST="linux-x86_64-cpython312"
def digest(data):return sha256(data).hexdigest()


def verify(cohort,chrome):
    public=cohort/"test-public-key.bin";key_bytes=public.read_bytes()
    baseline_sha=digest((cohort/"manifest.json").read_bytes())
    with TemporaryDirectory(prefix="lfc-profile-dashboard-") as temp:
        root=Path(temp);bench=root/"bench";bench.mkdir(mode=0o700)
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-dashboard","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20);key.chmod(0o600)
        cache=GitHubBenchCache(bench/"cache",Offline(),key_bytes,HOST)
        result,status=initialize_local(cache,cohort,baseline_sha,digest(key_bytes),bench/"host",bench/"runtime",cert,key)
        assert result=="activated" and not status["live_health_verified"]
        sequence=status["current"]["sequence"]
        policy=root/"policy.json";policy.write_bytes(encode_canonical(POLICY));policy.chmod(0o600)
        value={"schema_version":1,"profile":"test","host_platform":HOST,"bench_root":str(bench),"baseline":str(cohort),
               "baseline_manifest_sha256":baseline_sha,"trusted_key":str(public),"trusted_key_sha256":digest(key_bytes),
               "tls_cert":str(cert),"tls_key":str(key),"ci_policy":str(policy),"ci_policy_sha256":digest(policy.read_bytes()),
               "migration_evidence_sha256":None,"session":{"bind":"192.168.2.1","clients":["192.168.2.2"],"lifetime":900,
               "owner_bind_ipv6":None,"owner_inventory":None,"promotion":None}}
        path=root/"profile.json";path.write_text(json.dumps(value));path.chmod(0o600)
        reports=BenchReportLog(bench/"cache"/"reports");reports.append("host-updater",HOST,"rollback-verified",release_details(parse_release((cohort/"manifest.json").read_bytes())))
        controller=ProfileController(path,load_profile(path))
        assert controller.status()["journal"]["current"]["sequence"]==sequence
        state_before=(bench/"host"/"state.json").read_bytes()
        with Dashboard(controller) as server,sync_playwright() as p:
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                browser=p.chromium.launch(executable_path=str(chrome),args=["--no-sandbox"])
                ctx=browser.new_context(viewport={"width":1280,"height":900})
                page=ctx.new_page();page.goto(server.origin)
                page.get_by_label("One-time code").fill(server.access.code);page.get_by_role("button",name="Open test console").click()
                expect(page.get_by_text("Verified committed release")).to_be_visible(timeout=15000)
                expect(page.get_by_text(f"Current sequence {sequence}")).to_be_visible()
                assert str(root) not in page.content() and str(cohort) not in page.content()
                page.get_by_role("link",name="Verify store status").click()
                expect(page.get_by_text("verified-committed-generation",exact=False)).to_be_visible(timeout=20000)
                page.get_by_role("link",name="View reports").click()
                expect(page.get_by_text("UPDATE_ROLLBACK_VERIFIED",exact=False)).to_be_visible()
                expect(page.get_by_text("known-good-restored · sequence "+str(sequence),exact=False)).to_be_visible()
                with _locked(reports.root/".report.lock"):
                    page.reload()
                    expect(page.get_by_text("Report writer is busy",exact=False)).to_be_visible(timeout=20000)
                page.reload()
                expect(page.get_by_text("UPDATE_ROLLBACK_VERIFIED",exact=False)).to_be_visible()
                page.set_viewport_size({"width":390,"height":844});page.goto(server.origin)
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                page.get_by_role("button",name="Review an early update check").click()
                expect(page.get_by_text(baseline_sha,exact=True)).to_be_visible(timeout=20000)
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                assert not read_status(bench/"host",bench/"cache",key_bytes,HOST)["wake_history"]
                page.get_by_role("button",name="Queue this check").click()
                expect(page.get_by_text("Early normal update check queued",exact=False)).to_be_visible(timeout=20000)
                wake=read_status(bench/"host",bench/"cache",key_bytes,HOST)["wake_history"]
                assert len(wake)==1 and wake[0]["status"]=="queued" and wake[0]["manifest_sha256"]==baseline_sha
                assert (bench/"host"/"state.json").read_bytes()==state_before
                page.get_by_role("button",name="Sign out").click()
                expect(page.get_by_label("One-time code")).to_be_visible()
                ctx.close();browser.close()
            finally:server.shutdown();thread.join(3)
        print("Actual signed private profile, desktop/mobile Chromium dashboard, real local status/store/log commands and reviewed wake queued without journal mutation or network/Actions passed.")

if __name__=="__main__":verify(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
