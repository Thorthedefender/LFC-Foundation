"""Local-only test CI metadata and automatic activation; no real workflow execution."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts")]
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lfc_foundation.values import encode_canonical
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.ecosystem.fixture import FixtureRuntime
from bench_update.ci_gate import DOMAIN,REPO,verify_ci,ReadOnlyActions,ACTIONS
from bench_update.automatic import auto_once
from bench_update.cache import GitHubBenchCache
from bench_update.reports import BenchReportLog
from test_github_bench_release import Source,release,HOST,NOW

HEAD="a"*40
PATH=".github/workflows/manual-cohort.yml"
POLICY={"schema_version":1,"repository":REPO,"workflows":[{"workflow_id":42,"path":PATH,
    "head_sha":HEAD,"required_jobs":["build","integration"]}]}

class Reader:
    def __init__(self):
        self.metadata={"id":200,"workflow_id":42,"run_attempt":1,"head_sha":HEAD,"path":PATH,
            "event":"workflow_dispatch","status":"completed","conclusion":"success","head_repository":{"full_name":REPO}}
        self.results={"total_count":2,"jobs":[{"name":n,"run_id":200,"head_sha":HEAD,"status":"completed","conclusion":"success"} for n in ("build","integration")]}
        self.calls=[]
    def run(self,run,attempt):
        self.calls.append(("run",run,attempt));return self.metadata
    def jobs(self,run,attempt):
        self.calls.append(("jobs",run,attempt));return self.results

def proof(policy,manifest,signer,*,changes=None):
    row={"schema_version":1,"manifest_sha256":sha256(manifest).hexdigest(),
        "policy_sha256":sha256(policy).hexdigest(),"runs":[{"workflow_id":42,"run_id":200,"attempt":1}]}
    if changes:row.update(changes)
    data=encode_canonical(row)
    return data,signer.sign(DOMAIN+data)

class CI(TestCase):
    def test_exact_policy_signature_run_attempt_and_required_jobs(self):
        signer=Ed25519PrivateKey.generate();key=signer.public_key().public_bytes_raw()
        manifest=b"synthetic exact signed manifest"
        policy=encode_canonical(POLICY);evidence,sig=proof(policy,manifest,signer)
        reader=Reader();self.assertTrue(verify_ci(policy,evidence,sig,key,manifest,reader))
        self.assertEqual(reader.calls,[("run",200,1),("jobs",200,1)])
        for field,wrong in (("status","in_progress"),("conclusion","failure"),("run_attempt",2),("head_sha","b"*40),("path",".github/workflows/other.yml"),("event","pull_request"),("head_repository",{"full_name":"foreign/repo"})):
            with self.subTest(field=field):
                reader=Reader();reader.metadata[field]=wrong
                with self.assertRaises(ReleaseError):verify_ci(policy,evidence,sig,key,manifest,reader)
        for mode in ("missing","skipped","duplicate","page","wrong-run"):
            reader=Reader()
            if mode=="missing":reader.results={"total_count":1,"jobs":reader.results["jobs"][:1]}
            if mode=="skipped":reader.results["jobs"][1]["conclusion"]="skipped"
            if mode=="duplicate":reader.results["jobs"][1]["name"]="build"
            if mode=="page":reader.results["total_count"]=101
            if mode=="wrong-run":reader.results["jobs"][1]["run_id"]=201
            with self.assertRaises(ReleaseError):verify_ci(policy,evidence,sig,key,manifest,reader)
        empty=deepcopy(POLICY);empty["workflows"]=[]
        for p,e,s,m in ((encode_canonical(empty),evidence,sig,manifest),(policy,evidence,b"x"*64,manifest),
                         (policy,evidence,sig,b"other manifest"),(policy,*proof(policy,manifest,signer,changes={"runs":[{"workflow_id":43,"run_id":200,"attempt":1}]}),manifest)):
            reader=Reader()
            with self.assertRaises(ValueError):verify_ci(p,e,s,key,m,reader)
            self.assertEqual(reader.calls,[])
    def test_auto_stage_only_until_exact_ci_and_rollback(self):
        with TemporaryDirectory() as temp:
            root=Path(temp);signer=Ed25519PrivateKey.generate();policy=encode_canonical(POLICY)
            source=Source(release(root,1,signer));cache=GitHubBenchCache(root/"cache",source,signer.public_key().public_bytes_raw(),HOST,clock=lambda:NOW)
            runtime=FixtureRuntime(root/"runtime")
            cert,key=root/"ca.pem",root/"key.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(key),"-out",str(cert),"-days","1",
                "-subj","/CN=synthetic-ci","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
            key.chmod(0o600)
            try:
                def auto(reader):return auto_once(cache,policy,reader,root/"host",runtime,cert,key)
                self.assertEqual(auto(Reader()),("ci-denied",None))
                self.assertFalse((root/"host").exists())
                def attach_evidence():
                    data,sig=proof(policy,source.files["manifest.json"],signer)
                    source.files.update({"ci-evidence.json":data,"ci-evidence.ed25519":sig})
                attach_evidence()
                bad=Reader();bad.results["jobs"][1]["conclusion"]="failure"
                self.assertEqual(auto(bad),("ci-denied",None))
                self.assertFalse((root/"host").exists())
                status,row=auto(Reader());self.assertEqual(status,"activated");self.assertEqual(row["current"]["sequence"],1)
                self.assertEqual(auto(Reader())[0],"current")
                source.files=release(root,2,signer,fail_worker=True);attach_evidence()
                status,row=auto(Reader());self.assertEqual(status,"rollback-verified");self.assertEqual(row["current"]["sequence"],1)
                self.assertEqual(auto(Reader())[0],"replay-denied")
                source.files=release(root,3,signer);attach_evidence()
                original=runtime.activate
                def interrupted(_):raise KeyboardInterrupt
                runtime.activate=interrupted
                try:
                    with self.assertRaises(KeyboardInterrupt):auto(Reader())
                finally:runtime.activate=original
                # No remote fetch or CI checks may prevent existing journal recovery.
                def offline():raise OSError("synthetic source offline")
                source.release=offline
                cert.unlink();key.unlink()
                reader=Reader()
                status,row=auto(reader);self.assertEqual(status,"rollback-verified")
                self.assertEqual(reader.calls,[])
                self.assertEqual(row["current"]["sequence"],1)
                logs=[row for _,_,_,row in BenchReportLog(cache.root/"reports")._records()]
                self.assertEqual(sum(row["result"]=="ci-denied" for row in logs),2)
                rollbacks=[r["release"]["sequence"] for r in logs if r["result"]=="rollback-verified"]
                self.assertEqual(rollbacks,[2,3])
            finally:runtime.stop()
    def test_fixed_read_only_attempt_urls(self):
        reader=ReadOnlyActions();seen=[]
        reader._get=lambda url:seen.append(url)
        reader.run(200,1);reader.jobs(200,1)
        self.assertEqual(seen,[ACTIONS+"200/attempts/1",ACTIONS+"200/attempts/1/jobs?per_page=100"])
        for bad in (True,"200/dispatch",0,-1):
            with self.assertRaises(ValueError):reader.run(bad,1)
