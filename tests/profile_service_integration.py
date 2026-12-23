"""Exact signed disposable private profile and real systemd unit verification.

No service installed or enabled, no real network or Actions. The unit control
tests elsewhere exercise a deterministic manager response fixture.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from hashlib import sha256
from unittest.mock import patch
from subprocess import run,CompletedProcess
import json,os,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
import benchctl
from bench_profile import load_profile
from bench_update.cache import GitHubBenchCache
from bench_update.local_bootstrap import initialize_local
from local_bootstrap_integration import Offline
from test_ci_gate import POLICY
from lfc_foundation.values import encode_canonical

HOST="linux-x86_64-cpython312"
def digest(data):return sha256(data).hexdigest()


def verify(cohort):
    public=cohort/"test-public-key.bin";key_bytes=public.read_bytes()
    baseline_sha=digest((cohort/"manifest.json").read_bytes())
    with TemporaryDirectory(prefix="lfc-profile-service-") as temp:
        root=Path(temp);bench=root/"bench";bench.mkdir(mode=0o700)
        cert,key=root/"cert.pem",root/"key.pem"
        run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-watch","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20);key.chmod(0o600)
        cache=GitHubBenchCache(bench/"cache",Offline(),key_bytes,HOST)
        policy=root/"policy.json";policy.write_bytes(encode_canonical(POLICY));policy.chmod(0o600)
        value={"schema_version":1,"profile":"test","host_platform":HOST,"bench_root":str(bench),"baseline":str(cohort),
               "baseline_manifest_sha256":baseline_sha,"trusted_key":str(public),"trusted_key_sha256":digest(key_bytes),
               "tls_cert":str(cert),"tls_key":str(key),"ci_policy":str(policy),"ci_policy_sha256":digest(policy.read_bytes()),
               "migration_evidence_sha256":None,"session":{"bind":"192.168.2.1","clients":["192.168.2.2"],"lifetime":900,
               "owner_bind_ipv6":None,"owner_inventory":None,"promotion":None}}
        profile_dir=root/"reviewed profile";profile_dir.mkdir(mode=0o700)
        path=profile_dir/"profile.json";path.write_text(json.dumps(value));path.chmod(0o600)
        out=root/"export";out.mkdir(mode=0o700)
        cli=[sys.executable,str(ROOT/"scripts/operator/benchctl.py"),"--profile",str(path)]
        denied=run(cli+["service-plan","--output-dir",str(out)],capture_output=True,timeout=30)
        assert denied.returncode==2 and not any(out.iterdir()) and not (bench/"host").exists()
        result,status=initialize_local(cache,cohort,baseline_sha,digest(key_bytes),bench/"host",bench/"runtime",cert,key)
        assert result=="activated"
        state_before=(bench/"host"/"state.json").read_bytes()
        exported=run(cli+["service-plan","--output-dir",str(out)],check=True,capture_output=True,timeout=30)
        report=json.loads(exported.stdout);assert not report["installed"] and not report["started"] and not report["enabled"]
        unit=out/report["name"];assert digest(unit.read_bytes())==report["unit_sha256"]
        assert report["profile_sha256"]==digest(path.read_bytes())
        assert unit.stat().st_mode&0o777==0o600
        # Real systemd parser inspection only; no daemon reload, enable or start.
        runtime_dir=root/"systemd-runtime";runtime_dir.mkdir(mode=0o700)
        verified=run(["systemd-analyze","--user","verify",str(unit)],capture_output=True,timeout=30,env={**os.environ,"XDG_RUNTIME_DIR":str(runtime_dir)})
        assert verified.returncode==0,verified.stderr.decode()
        # Running the same benchctl entrypoint with the approved digest passes
        # existing host checks, then would invoke only the ordinary watch.
        calls=[]
        def offline_watch(args,**kwargs):
            calls.append(args)
            return CompletedProcess(args,0)
        with patch.object(benchctl,"run",side_effect=offline_watch):
            assert benchctl.main(["--profile",str(path),"watch","--expected-profile-sha256",report["profile_sha256"]])==0
            assert len(calls)==1 and "watch" in calls[0]
            assert "--ci-policy" in calls[0] and "--expected-baseline-manifest-sha256" in calls[0]
            assert "--once" not in calls[0]
            # Same parsed values, changed raw profile digest: service fails before launch.
            path.write_bytes(path.read_bytes()+b"\n")
            assert benchctl.main(["--profile",str(path),"watch","--expected-profile-sha256",report["profile_sha256"]])==2
            assert len(calls)==1
        assert (bench/"host"/"state.json").read_bytes()==state_before
        print("Actual signed private TEST bootstrap, uninitialized denial, unit export and systemd parser, pinned watcher entrypoint, changed raw profile denial, unchanged journal passed.")

if __name__=="__main__":verify(Path(sys.argv[1]).resolve())
