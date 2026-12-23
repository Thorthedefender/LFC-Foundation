"""Actual signed packaged cohort + connected readiness, CI simulation and rollback.

Inputs are a previously independently verified local test cohort and public key.
CI metadata is entirely fabricated in this disposable test; no GitHub request,
workflow, published release or production installation.
"""
from datetime import datetime, timezone, timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
import subprocess
import os
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lfc_foundation.ecosystem.bench import DiagnosticBenchRuntime
from lfc_foundation.ecosystem.manifest import (verify_release,verify_compatibility,
    verify_artifacts,compatibility_evidence,build_release,sign_release,MAX_MANIFEST)
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.security import SecretValue
from lfc_foundation.values import new_id,format_timestamp,encode_canonical
from bench_update.cache import GitHubBenchCache,CHANNEL
from bench_update.automatic import auto_once
from bench_update.connected_runtime import ConnectedBenchRuntime,connected_arguments
from bench_update.reviewed_adapter import SELECTOR,MARKER
from bench_update.reports import BenchReportLog, record_safely
from test_ci_gate import Reader,POLICY,proof
from test_github_bench_release import Source


def execute(cohort,public_key,*,input_host="linux-x86_64-cpython312"):
    if input_host not in ("linux-x86_64-cpython312","linux-armv7-cpython313"):
        raise ValueError("Unsupported exact test input host")
    host="linux-x86_64-cpython312"
    raw=read_artifact(cohort,"manifest.json",MAX_MANIFEST)
    meta=verify_release(raw,read_artifact(cohort,"manifest.ed25519",64),
        read_artifact(public_key.parent,public_key.name,32),channel=CHANNEL,host_platform=input_host)
    verify_compatibility(read_artifact(cohort,"compatibility.json",MAX_MANIFEST),meta)
    verify_artifacts(cohort,meta)
    _,arguments=connected_arguments(cohort)
    assert arguments[1] in ("legacy","round2","round2-identity","round2-level0","round2-attendance","round2-wake","round2-department","round2-role","round3-pairing",SELECTOR)
    with TemporaryDirectory(prefix="lfc-connected-update-") as td:
        root=Path(td);signer=Ed25519PrivateKey.generate();public=signer.public_key().public_bytes_raw()
        policy=encode_canonical(POLICY)
        cert,key=root/"ca.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),
            "-out",str(cert),"-days","1","-subj","/CN=synthetic-connected",
            "-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],
            check=True,capture_output=True,timeout=20)
        key.chmod(0o600)
        components={r["id"]:{k:r[k] for k in ("name","source_commit","version")} for r in meta["artifacts"]}
        def candidate(sequence,*,unreviewed=False,historical=False):
            directory=root/("release-"+str(sequence));directory.mkdir(mode=0o700)
            for row in meta["artifacts"]:
                (directory/row["name"]).write_bytes(read_artifact(cohort,row["name"],row["size"]))
            if unreviewed:
                # Structurally valid, newly signed but deliberately not a reviewed
                # exact Website artifact. Never execute this modified package.
                with ZipFile(directory/components["website-service"]["name"],"a") as archive:
                    archive.writestr("synthetic-unreviewed-test-only.txt","different artifact")
            checks=["isolated synthetic readiness test"]
            if arguments[1]==SELECTOR and not historical:checks.append(MARKER)
            evidence=compatibility_evidence(directory,components,checks)
            now=datetime.now(timezone.utc).replace(microsecond=0)
            manifest=build_release(directory,release_id=new_id(),sequence=sequence,channel=CHANNEL,
                approval_id=new_id(),created_at=format_timestamp(now),expires_at=format_timestamp(now+timedelta(minutes=30)),
                host_platform=host,public_key=public,compatibility_sha256=sha256(evidence).hexdigest(),components=components)
            files={p.name:p.read_bytes() for p in directory.iterdir()}
            files.update({"manifest.json":manifest,"manifest.ed25519":sign_release(manifest,SecretValue(signer.private_bytes_raw()),profile="test"),
                          "compatibility.json":evidence})
            ci,sig=proof(policy,manifest,signer);files.update({"ci-evidence.json":ci,"ci-evidence.ed25519":sig})
            return files
        source=Source(candidate(1));cache=GitHubBenchCache(root/"cache",source,public,host)
        runtime=ConnectedBenchRuntime(DiagnosticBenchRuntime(root/"runtime",cert,key),public,host,
            report_failure=lambda phase,release:record_safely(cache.root/"reports","connected-readiness",host,phase,release))
        # Initial migration must see the independently signed staged bootstrap,
        # not the original manifest signed with a different key.
        stage=root/"bootstrap";stage.mkdir(mode=0o700)
        for name,raw in source.files.items():(stage/name).write_bytes(raw)
        website=stage/components["website-service"]["name"];payload=website.read_bytes();website.write_bytes(payload+b"x")
        try:
            runtime.setup_fresh(stage);raise AssertionError("Tampered bootstrap accepted")
        except ValueError:pass
        website.write_bytes(payload)
        runtime.setup_fresh(stage)
        def tick(reader):return auto_once(cache,policy,reader,root/"host",runtime,cert,key)
        try:
            bad=Reader();bad.results["jobs"][1]["conclusion"]="failure"
            assert tick(bad)==("ci-denied",None)
            old=os.environ.get("PYTHONOPTIMIZE");os.environ["PYTHONOPTIMIZE"]="1"
            try:result,report=tick(Reader())
            finally:
                if old is None:os.environ.pop("PYTHONOPTIMIZE",None)
                else:os.environ["PYTHONOPTIMIZE"]=old
            assert result=="activated",result
            assert report["current"]["sequence"]==1
            assert tick(Reader())[0]=="current"
            source.files=candidate(2,unreviewed=True)
            result,report=tick(Reader());assert result=="rollback-verified",result
            assert report["current"]["sequence"]==1
            reports=[row[3] for row in BenchReportLog(cache.root/"reports")._records()]
            assert any(r["component"]=="connected-readiness" and r["result"]=="cohort-denied"
                       and r["release"] is None for r in reports)
            assert any(r["component"]=="host-updater" and r["result"]=="rollback-verified" for r in reports)
            assert tick(Reader())[0]=="replay-denied"
            source.files=candidate(3)
            result,report=tick(Reader());assert result=="activated",result
            assert report["current"]["sequence"]==3
            assert tick(Reader())[0]=="current"
            if arguments[1]==SELECTOR:
                source.files=candidate(4,historical=True)
                result,report=tick(Reader());assert result=="rollback-verified",result
                assert report["current"]["sequence"]==3 and tick(Reader())[0]=="replay-denied"
            print("Exact actual connected service probe, CI-denied stage, diagnostics, signed unreviewed-cohort rollback, replay denial and next known-good activation passed.")
        finally:runtime.stop()


if __name__=="__main__":
    from argparse import ArgumentParser
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("cohort",type=Path);parser.add_argument("public_key",type=Path)
    parser.add_argument("--input-host",choices=("linux-x86_64-cpython312","linux-armv7-cpython313"),default="linux-x86_64-cpython312")
    args=parser.parse_args()
    execute(args.cohort.resolve(),args.public_key.resolve(),input_host=args.input_host)
