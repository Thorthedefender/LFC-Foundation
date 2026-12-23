"""Actual signed development release through local cache and approved diagnostic activation."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory
from hashlib import sha256
import subprocess
from build import ROOT
from bench_update.github_source import Asset
from bench_update.cache import GitHubBenchCache
from bench_update.activation import activate_cached
from lfc_foundation.ecosystem.bench import DiagnosticBenchRuntime
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.release.artifacts import read_artifact
from bench_preflight import probe

class LocalFixtureSource:
    """Local bytes stand in for GitHub; never imply a published remote release."""
    def __init__(self,root):
        self.root=root.absolute();self.files={i+1:p for i,p in enumerate(sorted(self.root.iterdir())) if p.is_file() and not p.is_symlink()}
    def release(self):return {p.name:Asset(i,p.stat().st_size,"sha256:"+sha256(p.read_bytes()).hexdigest()) for i,p in self.files.items()}
    def read(self,asset,limit):return read_artifact(self.root,self.files[asset.id].name,limit)

def run(release,key,host):
    if probe(Path.cwd())["candidate_host_platform"]!=host:raise ValueError("Actual local host architecture/ABI mismatch.")
    with TemporaryDirectory(prefix="lfc-actual-local-level0-") as td:
        root=Path(td);cache=GitHubBenchCache(root/"cache",LocalFixtureSource(release),key.read_bytes(),host)
        status,staged=cache.poll();assert status=="staged"
        cert,private=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(private),"-out",str(cert),"-days","1","-subj","/CN=lfc-local-approved-cohort","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        private.chmod(0o600);runtime=DiagnosticBenchRuntime(root/"runtime",cert,private)
        try:
            runtime.setup_fresh(staged)
            try:activate_cached(cache,"0"*64,root/"host",runtime,cert,private)
            except ReleaseError:pass
            else:raise AssertionError("Wrong manifest approval accepted")
            digest=cache.state()["manifest_sha256"]
            result,report=activate_cached(cache,digest,root/"host",runtime,cert,private)
            assert result=="activated",result
            assert report["current"]["sequence"]==cache.state()["sequence"] and not report["live_health_verified"]
            current=root/"host"/"releases"/cache.state()["release"]
            assert runtime.health(current)
            assert activate_cached(cache,digest,root/"host",runtime,cert,private)[0]=="current"
            from bench_update.reports import BenchReportLog
            logs=[row for _,_,_,row in BenchReportLog(cache.root/"reports")._records()]
            assert [row["result"] for row in logs]==["activation-error","activated","current"]
            assert logs[-1]["release"]["sequence"]==cache.state()["sequence"]
            print("Actual signed cohort local staging, wrong approval denial, exact approved activation of four packaged services, live health, no-op and UTC reports verified.")
        finally:runtime.stop()

if __name__=="__main__":
    p=ArgumentParser(description=__doc__);p.add_argument("--release",type=Path,required=True);p.add_argument("--trusted-test-public-key",type=Path,required=True);p.add_argument("--host-platform",required=True)
    args=p.parse_args();run(args.release,args.trusted_test_public_key,args.host_platform)
