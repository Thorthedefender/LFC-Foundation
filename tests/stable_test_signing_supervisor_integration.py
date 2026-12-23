"""Actual TEST-only stable signer→bootstrap→CI review→normal watcher, zero GitHub."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from provision_test_signing import provision_test_signing
from ecosystem_release import assemble, verify
from bench_update.cache import CHANNEL, GitHubBenchCache
from bench_update.ci_evidence import prepare, sign, digest
from bench_update.connected_runtime import ConnectedBenchRuntime
from bench_update.local_bootstrap import initialize_local
from bench_update.persistent_runtime import PersistentDiagnosticRuntime
from bench_update.supervisor import BenchSupervisor
from connected_bench_supervisor import host_binding, watcher_lock
from lfc_foundation.values import encode_canonical
from test_ci_gate import Reader, POLICY
from test_github_bench_release import Source
from local_bootstrap_integration import Offline

HOST = "linux-x86_64-cpython312"


def payload(directory):
    return {p.name:p.read_bytes() for p in directory.iterdir() if p.is_file()}


def run(recipe):
    # Provision outside the checkout/workspace in an isolated temporary root,
    # exactly the same external protected-key path as the owner-local tooling.
    with TemporaryDirectory(prefix="lfc-stable-keys-",dir="/tmp") as td:
        root=Path(td);private=root/"signers";pins=provision_test_signing(private,confirm_test_only=True)
        public=private/"release-ed25519.pub";p256=private/"native-p256.pub"
        ed_key=private/"release-ed25519.seed";p_key=private/"native-p256.scalar"
        immutable={p.name:sha256(p.read_bytes()).hexdigest() for p in private.iterdir()}
        ed_digest=pins["ed25519_public_sha256"];p_digest=pins["p256_public_sha256"]
        signer_options={"test_ed25519_key":ed_key,"test_ed25519_public_sha256":ed_digest,
                        "test_p256_key":p_key,"test_p256_public_sha256":p_digest}
        first,second=root/"sequence1",root/"sequence2"
        for sequence,directory in ((1,first),(2,second)):
            assemble(recipe,directory,CHANNEL,HOST,sequence,**signer_options)
            verify(directory,public,CHANNEL,HOST,require_native_receipts=True,p256_key=p256,require_p256=True)
            assert (directory/"test-public-key.bin").read_bytes()==public.read_bytes()
            assert (directory/"native-p256-test-public-key.bin").read_bytes()==p256.read_bytes()
        first_files,second_files=payload(first),payload(second)
        first_sha=digest(first_files["manifest.json"]);second_sha=digest(second_files["manifest.json"])
        assert first_sha!=second_sha
        from lfc_foundation.ecosystem.manifest import parse_release
        first_manifest=parse_release(first_files["manifest.json"]);second_manifest=parse_release(second_files["manifest.json"])
        assert first_manifest["artifacts"]==second_manifest["artifacts"]
        assert first_manifest["sequence"]==1 and second_manifest["sequence"]==2
        assert first_manifest["key_id"]==second_manifest["key_id"]==ed_digest
        cert,key=root/"tls-cert.pem",root/"tls-key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256",
            "-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-stable-test",
            "-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600)
        cache=GitHubBenchCache(root/"cache",Offline(),public.read_bytes(),HOST)
        host,runtime_path=root/"host",root/"runtime"
        result,status=initialize_local(cache,first,first_sha,ed_digest,host,runtime_path,cert,key)
        assert result=="activated" and status["current"]["sequence"]==1 and status["current"]["release_id"]==first_manifest["release_id"]
        assert cache.state() is None and not any(cache.releases.iterdir())
        state1=(host/"state.json").read_bytes()
        policy=encode_canonical(POLICY)
        common=(second,HOST,public.read_bytes(),ed_digest,policy,digest(policy),second_sha,second_sha,True)
        preview=root/"review";signed=root/"signed";runs=[{"workflow_id":42,"run_id":200,"attempt":1}]
        evidence=prepare(*common,runs,Reader(),preview)
        sign(*common,preview,digest(evidence),ed_key,Reader(),signed)
        assert (signed/"ci-evidence.json").read_bytes()==evidence
        signature=(signed/"ci-evidence.ed25519").read_bytes()
        source=Source({**second_files,**payload(signed)})
        cache.source=source
        binding=host_binding(cache,host,runtime=runtime_path,baseline=first)
        with watcher_lock(host):
            diagnostic=PersistentDiagnosticRuntime(runtime_path,cert,key,first,binding)
            assert not diagnostic.fresh
            data_before=diagnostic._state()
            runtime=ConnectedBenchRuntime(diagnostic,cache.key,cache.host)
            reader=Reader()
            supervisor=BenchSupervisor(cache,policy,reader,host,runtime,cert,key)
            try:
                # Validly transported but tampered signature: stage only, no
                # CI API query and no journal/data mutation.
                source.files["ci-evidence.ed25519"]=bytes([signature[0]^1])+signature[1:]
                assert supervisor.tick()==("ci-denied",None)
                assert reader.calls==[] and (host/"state.json").read_bytes()==state1
                assert diagnostic.continuity(data_before)
                with supervisor.session_release() as committed:
                    assert digest((committed/"manifest.json").read_bytes())==first_sha and runtime.health(committed)
                # Fresh signature, failed required job: again cannot activate.
                source.files["ci-evidence.ed25519"]=signature
                reader.results["jobs"][1]["conclusion"]="failure"
                assert supervisor.tick()==("ci-denied",None)
                assert (host/"state.json").read_bytes()==state1 and diagnostic.continuity(data_before)
                # Actual normal supervisor tick consumes the independently
                # locally prepared/test-signed proof with fresh fake metadata.
                reader.results["jobs"][1]["conclusion"]="success"
                outcome,report=supervisor.tick()
                assert outcome=="activated" and report["current"]["sequence"]==2
                assert report["current"]["release_id"]==second_manifest["release_id"] and report["pending"] is None and not report["blocked"]
                assert diagnostic.continuity(data_before)
                with supervisor.session_release() as committed:
                    assert digest((committed/"manifest.json").read_bytes())==second_sha and runtime.health(committed)
                old=host/"releases"/f"r-{1:010d}-{first_manifest['release_id']}"
                assert digest((old/"manifest.json").read_bytes())==first_sha
                assert cache.state()["manifest_sha256"]==second_sha
                final=(host/"state.json").read_bytes()
                assert supervisor.tick()[0]=="current"
                assert (host/"state.json").read_bytes()==final and diagnostic.continuity(data_before)
            finally:
                runtime.stop()
        assert payload(first)==first_files and payload(second)==second_files
        assert immutable=={p.name:sha256(p.read_bytes()).hexdigest() for p in private.iterdir()}
        secrets=(ed_key.read_bytes(),p_key.read_bytes())
        for directory in (first,second,cache.root,host,runtime_path,preview,signed):
            for path in directory.rglob("*"):
                if path.is_file():
                    raw=path.read_bytes()
                    assert all(secret not in raw for secret in secrets)
        print("Actual stable TEST-key sequence1 bootstrap → tampered evidence and failed job stage-only → reviewed sequence2 normal watcher activation; same immutable artifact bytes, healthy persistent DB continuity, prior release retained, private keys absent outside holder. No external network/Actions.")


if __name__=="__main__":
    run(Path(sys.argv[1]).resolve())
