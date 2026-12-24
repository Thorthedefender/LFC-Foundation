"""Real signed TEST host status relay survives ordinary connected-session lease."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
import json
import os
import socket
import ssl
import subprocess
import sys
import urllib.request
import urllib.error

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from bench_update.cache import CHANNEL,GitHubBenchCache
from bench_update.local_bootstrap import initialize_local
from bench_update.operator_status import _locked
from ecosystem_release import assemble,verify
from provision_test_signing import provision_test_signing
from local_bootstrap_integration import Offline
from stable_test_signing_supervisor_integration import HOST
from lfc_foundation.values import encode_canonical,new_id


def digest(data):return sha256(data).hexdigest()


def certificate(root,name):
    cert,key=root/(name+".pem"),root/(name+".key")
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),
                    "-out",str(cert),"-days","1","-subj","/CN=synthetic-status-relay",
                    "-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],
                   check=True,capture_output=True,timeout=20)
    key.chmod(0o600)
    return cert,key


def run(recipe):
    with TemporaryDirectory(prefix="lfc-persistent-status-") as td:
        root=Path(td);signers=root/"signers";pins=provision_test_signing(signers,confirm_test_only=True)
        trusted=signers/"release-ed25519.pub";release=root/"release"
        assemble(recipe,release,CHANNEL,HOST,1,test_ed25519_key=signers/"release-ed25519.seed",
                 test_ed25519_public_sha256=pins["ed25519_public_sha256"],test_p256_key=signers/"native-p256.scalar",
                 test_p256_public_sha256=pins["p256_public_sha256"])
        verify(release,trusted,CHANNEL,HOST,require_native_receipts=True,p256_key=signers/"native-p256.pub",require_p256=True)
        manifest=digest((release/"manifest.json").read_bytes())
        bench=root/"bench";bench.mkdir(mode=0o700)
        host,cache_path,runtime=(bench/name for name in ("host","cache","runtime"))
        cert,key=certificate(root,"diagnostic")
        cache=GitHubBenchCache(cache_path,Offline(),trusted.read_bytes(),HOST)
        result,status=initialize_local(cache,release,manifest,pins["ed25519_public_sha256"],host,runtime,cert,key)
        assert result=="activated" and status["current"]["sequence"]==1
        profile=root/"profile.json"
        profile.write_bytes(encode_canonical({"schema_version":1,"profile":"test","host_platform":HOST,"bench_root":str(bench),
            "baseline":str(release),"baseline_manifest_sha256":manifest,"trusted_key":str(trusted),"trusted_key_sha256":digest(trusted.read_bytes()),
            "tls_cert":str(cert),"tls_key":str(key),"ci_policy":None,"ci_policy_sha256":None,"migration_evidence_sha256":None,
            "session":{"bind":"192.168.2.2","clients":["192.168.2.3"],"lifetime":900,
                       "owner_bind_ipv6":None,"owner_inventory":None,"promotion":None}}))
        profile.chmod(0o600)
        protected=root/"status";protected.mkdir(mode=0o700)
        ca,tls_key=certificate(protected,"status")
        proof=protected/"proof.txt";proof.write_text("synthetic-read-only-status-proof-1234567890");proof.chmod(0o600)
        org,event=new_id(),new_id()
        with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        origin=f"https://127.0.0.1:{port}"
        config=protected/"gateway.json";config.write_bytes(encode_canonical({"org_id":org,"event_id":event,"origin":origin,
                  "ca_file":ca.name,"read_proof":proof.name}));config.chmod(0o600)
        gateway_sha=digest(config.read_bytes())
        cert_sha=digest(ssl.PEM_cert_to_DER_cert(ca.read_text()))
        command=[sys.executable,str(ROOT/"scripts/operator/benchctl.py"),"--profile",str(profile),"owner-status-relay",
                 "--expected-profile-sha256",digest(profile.read_bytes()),"--status-config",str(config),
                 "--expected-status-config-sha256",gateway_sha,"--status-certificate-sha256",cert_sha,
                 "--status-tls-key",str(tls_key)]
        wrong=command.copy();wrong[wrong.index("--expected-profile-sha256")+1]="0"*64
        assert subprocess.run(wrong,capture_output=True,timeout=20).returncode==2
        wrong=command.copy();wrong[wrong.index("--expected-status-config-sha256")+1]="0"*64
        assert subprocess.run(wrong,capture_output=True,timeout=20).returncode==2
        wrong=command.copy();wrong[wrong.index("--status-certificate-sha256")+1]="0"*64
        assert subprocess.run(wrong,capture_output=True,timeout=20).returncode==2
        # Plan through the real CLI against this exact signed host, then
        # verify with the real unit parser and a deterministic manager fixture.
        out=root/"unit-export";out.mkdir(mode=0o700)
        plan_command=command.copy();plan_command[plan_command.index("owner-status-relay")]="owner-status-service-plan"
        plan_command+=["--output-dir",str(out)]
        report=json.loads(subprocess.run(plan_command,check=True,capture_output=True,timeout=25).stdout)
        assert report["status"]=="reviewed-owner-status-unit-exported"
        assert not any(report[k] for k in ("installed","enabled","started","deployment_authorized"))
        unit=out/report["name"];assert digest(unit.read_bytes())==report["unit_sha256"] and unit.stat().st_mode&0o777==0o600
        assert "owner-status-relay" in unit.read_text() and proof.read_text() not in unit.read_text() and "Restart=no" in unit.read_text()
        assert subprocess.run(plan_command,capture_output=True,timeout=20).returncode==2
        # Export a separate diagnostics plan using only the exact registered
        # public profile and independently pinned existing host/status config.
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        from base64 import b64encode
        registered=root/"registered";registered.mkdir(mode=0o700)
        entries=[]
        for index,client in enumerate(("windows","android"),10):
            key_pair=ec.generate_private_key(ec.SECP256R1())
            entries.append({"client":client,"device":new_id(),"ipv6":f"fd12::{index}",
                "spki_b64":b64encode(key_pair.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode()})
        value={"schema_version":1,"profile":"test","actor":new_id(),"subject":new_id(),"org":org,"event":event,
               "devices":sorted(entries,key=lambda row:row["device"])}
        public_profile=registered/"profile.json";public_profile.write_bytes(encode_canonical(value));public_profile.chmod(0o600)
        profile_sha=digest(public_profile.read_bytes())
        diag_out=root/"diag-export";diag_out.mkdir(mode=0o700)
        diag_command=command.copy();diag_command[diag_command.index("owner-status-relay")]="owner-diagnostics-plan"
        diag_command+=["--registered-profile-root",str(registered),"--registered-profile-sha256",profile_sha,"--output-dir",str(diag_out)]
        bad=diag_command.copy();bad[bad.index("--registered-profile-sha256")+1]="0"*64
        assert subprocess.run(bad,capture_output=True,timeout=20).returncode==2
        bad=diag_command.copy();bad[bad.index("--output-dir")+1]=str(registered)
        assert subprocess.run(bad,capture_output=True,timeout=20).returncode==2
        original_marker=(host/"host-binding.json").read_bytes()
        diag_report=json.loads(subprocess.run(diag_command,check=True,capture_output=True,timeout=25).stdout)
        assert diag_report["status"]=="reviewed-registered-test-diagnostics-plan-exported" and not diag_report["activated"]
        diag=diag_out/"owner-registered-diagnostics.json"
        assert digest(diag.read_bytes())==diag_report["config_sha256"] and diag.stat().st_mode&0o777==0o600
        assert json.loads(diag.read_bytes())=={"schema_version":1,"profile":"test","org_id":org,"event_id":event,
            "owner_profile_sha256":profile_sha,"status_config_sha256":gateway_sha,"status_ca_sha256":cert_sha,
            "host_root":str(host),"host_binding_sha256":digest(original_marker)}
        assert proof.read_text() not in diag.read_text() and str(tls_key) not in diag.read_text()
        assert subprocess.run(diag_command,capture_output=True,timeout=20).returncode==2
        assert (host/"host-binding.json").read_bytes()==original_marker
        print("PASS registered diagnostics plan exact local signed host and independently scoped public profile; no overwrite or activation.")
        runtime_dir=root/"systemd-runtime";runtime_dir.mkdir(mode=0o700)
        verify_unit=subprocess.run(["systemd-analyze","--user","verify",str(unit)],capture_output=True,timeout=30,
                                   env={**os.environ,"XDG_RUNTIME_DIR":str(runtime_dir)})
        assert verify_unit.returncode==0,verify_unit.stderr.decode()
        sys.path.insert(0,str(ROOT/"scripts/operator"))
        from owner_status_service import plan
        from profile_service import UserService
        from test_profile_service import Fixture
        reviewed=plan(profile,digest(profile.read_bytes()),config,gateway_sha,cert_sha,tls_key)
        assert reviewed.unit==unit.read_bytes()
        fake_home=root/"fake-home";installed=fake_home/".config/systemd/user"/reviewed.name
        installed.parent.mkdir(parents=True,mode=0o700);installed.write_bytes(reviewed.unit);installed.chmod(0o600)
        runner=Fixture(installed);service=UserService(reviewed,runner=runner,home=fake_home)
        assert service.control("start")["process_state"]=="active"
        assert service.control("stop")["process_state"]=="inactive"
        runner.values["DropInPaths"]="/tmp/denied-override.conf"
        try:service.control("start");raise AssertionError("Override accepted")
        except ValueError:pass
        assert len([a for a in runner.calls if a[3]=="start"])==1
        print("Independent relay unit export, real systemd user-unit parser, exact typed fixture start/stop and override denial passed.")
        tracked=[host/"state.json",host/"host-binding.json",runtime/"runtime-marker.json",
                 runtime/"reg"/"reg.sqlite3",runtime/"staff"/"staff.sqlite3",runtime/"website"/"website.sqlite3"]
        before={p:digest(p.read_bytes()) for p in tracked}
        proc=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            import select
            assert select.select([proc.stdout],[],[],25)[0]
            first=json.loads(proc.stdout.readline());assert first["status"]=="readonly-master-status-relay"
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca))))
            route=f"/internal/update-status/v1/orgs/{org}/events/{event}"
            def read(token=None,path=route,headers=None):
                request=urllib.request.Request(origin+path,headers={"Authorization":"Bearer "+(token or proof.read_text()),**(headers or {})})
                try:
                    with opener.open(request,timeout=5) as res:return res.status,json.load(res)
                except urllib.error.HTTPError as res:return res.code,json.load(res)
            with _locked(host/"connected-session.lock"):
                code,value=read();assert code==200 and value["update"]["current"]["sequence"]==1
                assert value["update"]["current"]["components"]["owner-service"]==json.loads(recipe.read_text())["components"]["owner-service"]["version"]
                assert not value["update"]["live_health_verified"]
                with _locked(host/"update.lock"):
                    code,busy=read();assert code==200 and busy["update"]["status"]=="busy" and busy["update"]["current"] is None
                assert read()[1]["update"]["status"]=="available"
            assert read("x"*43)[0]==403
            assert read(path="/healthz")[0]==403
            assert read(headers={"Origin":"https://synthetic.invalid"})[0]==403
            assert read(headers={"X-Forwarded-For":"127.0.0.1"})[0]==403
            valid=config.read_bytes();config.write_bytes(valid+b" ")
            assert read()[0]==503
            config.write_bytes(valid)
            assert read()[0]==200
            old=proof.read_bytes();proof.write_bytes(b"x"*43)
            assert read()[0]==503
            proof.write_bytes(old)
            assert read()[0]==200
            assert before=={p:digest(p.read_bytes()) for p in tracked}
            print("Actual signed owning host: separate private status relay during ordinary session lease, busy update lock, wrong proof/route/headers/config denial, journal and stores unchanged.")
        finally:
            proc.terminate()
            try:proc.wait(timeout=8)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
            if proc.returncode not in (0,-15):raise RuntimeError(proc.stderr.read())


if __name__=="__main__":run(Path(sys.argv[1]).resolve())
