"""Actual local signed host and independent private persistent wake proof."""
from pathlib import Path
from tempfile import TemporaryDirectory
from hashlib import sha256
import http.client,json,os,select,socket,ssl,subprocess,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests"),str(ROOT/"scripts/operator")]
from bench_update.cache import CHANNEL,GitHubBenchCache
from bench_update.ci_evidence import digest
from bench_update.local_bootstrap import initialize_local
from bench_update.operator_status import _locked
from bench_update.wake_mailbox import WakeMailbox
from ecosystem_release import assemble
from lfc_foundation.values import encode_canonical,new_id
from local_bootstrap_integration import Offline
from provision_test_signing import provision_test_signing
from stable_test_signing_supervisor_integration import HOST
from test_ci_gate import POLICY
from persistent_owner_status_relay_integration import certificate

def available_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0));return sock.getsockname()[1]

def run(recipe):
    with TemporaryDirectory(prefix="lfc-persistent-wake-") as td:
        root=Path(td);signers=root/"signers";pins=provision_test_signing(signers,confirm_test_only=True)
        public=signers/"release-ed25519.pub";release=root/"release"
        assemble(recipe,release,CHANNEL,HOST,1,test_ed25519_key=signers/"release-ed25519.seed",
                 test_ed25519_public_sha256=pins["ed25519_public_sha256"],test_p256_key=signers/"native-p256.scalar",
                 test_p256_public_sha256=pins["p256_public_sha256"])
        manifest=digest((release/"manifest.json").read_bytes());bench=root/"bench";bench.mkdir(mode=0o700)
        cert,key=certificate(root,"host");cache=GitHubBenchCache(bench/"cache",Offline(),public.read_bytes(),HOST)
        outcome,result=initialize_local(cache,release,manifest,digest(public.read_bytes()),bench/"host",bench/"runtime",cert,key)
        assert outcome=="activated"
        policy=root/"policy.json";policy.write_bytes(encode_canonical(POLICY));policy.chmod(0o600)
        profile=root/"profile.json";profile.write_bytes(encode_canonical({"schema_version":1,"profile":"test","host_platform":HOST,
            "bench_root":str(bench),"baseline":str(release),"baseline_manifest_sha256":manifest,"trusted_key":str(public),
            "trusted_key_sha256":digest(public.read_bytes()),"tls_cert":str(cert),"tls_key":str(key),"ci_policy":str(policy),
            "ci_policy_sha256":digest(policy.read_bytes()),"migration_evidence_sha256":None,
            "session":{"bind":"192.168.50.1","clients":["192.168.50.2"],"lifetime":900,"owner_bind_ipv6":None,"owner_inventory":None,"promotion":None}}))
        profile.chmod(0o600)
        status= root/"status";status.mkdir(mode=0o700)
        wake= root/"wake";wake.mkdir(mode=0o700)
        scert,_=certificate(status,"status");wcert,wkey=certificate(wake,"wake")
        sproof=status/"proof.txt";wproof=wake/"proof.txt"
        sproof.write_text("synthetic-read-status-proof-1234567890");wproof.write_text("synthetic-wake-command-proof-1234567890")
        sproof.chmod(0o600);wproof.chmod(0o600)
        org,event=new_id(),new_id();sport,wport=available_port(),available_port()
        while wport==sport:wport=available_port()
        sconfig=status/"gateway.json";wconfig=wake/"gateway.json"
        for config,ca,proof,port,field in ((sconfig,scert,sproof,sport,"read_proof"),(wconfig,wcert,wproof,wport,"wake_proof")):
            config.write_bytes(encode_canonical({"org_id":org,"event_id":event,"ca_file":ca.name,"origin":f"https://127.0.0.1:{port}",field:proof.name}))
            config.chmod(0o600)
        cmd=[sys.executable,str(ROOT/"scripts/operator/benchctl.py"),"--profile",str(profile),"owner-wake-relay",
             "--expected-profile-sha256",digest(profile.read_bytes()),"--wake-config",str(wconfig),
             "--expected-wake-config-sha256",digest(wconfig.read_bytes()),"--wake-certificate-sha256",digest(ssl.PEM_cert_to_DER_cert(wcert.read_text())),
             "--wake-tls-key",str(wkey),"--status-config",str(sconfig),"--expected-status-config-sha256",digest(sconfig.read_bytes())]
        wrong=cmd.copy();wrong[wrong.index("--expected-wake-config-sha256")+1]="0"*64
        assert subprocess.run(wrong,capture_output=True,timeout=15).returncode==2
        original=wproof.read_bytes();wproof.write_bytes(sproof.read_bytes())
        assert subprocess.run(cmd,capture_output=True,timeout=15).returncode==2
        wproof.write_bytes(original)
        protected=[bench/"host"/"state.json",bench/"host"/"host-binding.json",bench/"runtime"/"runtime-marker.json",
                   *(bench/"runtime"/s/(s+".sqlite3") for s in ("staff","reg","website"))]
        before={p:digest(p.read_bytes()) for p in protected}
        # Export a reviewed local user unit with the exact independent inputs.
        out=root/"unit-export";out.mkdir(mode=0o700)
        plan_cmd=cmd.copy();plan_cmd[plan_cmd.index("owner-wake-relay")]="owner-wake-service-plan"
        plan_cmd+=["--output-dir",str(out)]
        report=json.loads(subprocess.run(plan_cmd,check=True,capture_output=True,timeout=25).stdout)
        assert report["status"]=="reviewed-owner-wake-unit-exported"
        assert not any(report[k] for k in ("installed","enabled","started","deployment_authorized","github_actions_authorized"))
        unit=out/report["name"];assert digest(unit.read_bytes())==report["unit_sha256"] and unit.stat().st_mode&0o777==0o600
        assert "owner-wake-relay" in unit.read_text() and "Restart=no" in unit.read_text()
        assert all(secret not in unit.read_bytes() for secret in (wproof.read_bytes(),sproof.read_bytes(),wkey.read_bytes()))
        assert subprocess.run(plan_cmd,capture_output=True,timeout=20).returncode==2
        runtime_dir=root/"systemd-runtime";runtime_dir.mkdir(mode=0o700)
        verified=subprocess.run(["systemd-analyze","--user","verify",str(unit)],capture_output=True,timeout=30,
                                env={**os.environ,"XDG_RUNTIME_DIR":str(runtime_dir)})
        assert verified.returncode==0,verified.stderr.decode()
        from owner_wake_service import plan
        from profile_service import UserService
        from test_profile_service import Fixture
        inputs=(profile,digest(profile.read_bytes()),wconfig,digest(wconfig.read_bytes()),digest(ssl.PEM_cert_to_DER_cert(wcert.read_text())),
                wkey,sconfig,digest(sconfig.read_bytes()))
        reviewed=plan(*inputs);assert reviewed.unit==unit.read_bytes()
        fake_home=root/"fake-home";installed=fake_home/".config/systemd/user"/reviewed.name
        installed.parent.mkdir(parents=True,mode=0o700);installed.write_bytes(reviewed.unit);installed.chmod(0o600)
        runner=Fixture(installed);service=UserService(reviewed,runner=runner,home=fake_home)
        assert service.control("start")["process_state"]=="active"
        with _locked(bench/"host"/"update.lock"):
            try:plan(*inputs);raise AssertionError("Busy plan/start allowed")
            except (ValueError,OSError):pass
            # Stop/status can still identify the exact unit, without reading a
            # busy or pending host journal or claiming live release health.
            assert plan(*inputs,require_ready=False)==reviewed
            assert not service.status()["live_health_verified"]
            assert service.control("stop")["process_state"]=="inactive"
        runner.values["DropInPaths"]="/tmp/denied-override.conf"
        try:service.control("start");raise AssertionError("Override accepted")
        except ValueError:pass
        assert len([a for a in runner.calls if a[3]=="start"])==1
        assert before=={p:digest(p.read_bytes()) for p in protected}
        assert WakeMailbox.read_records(bench/"host")==[]
        print("Independent wake unit export, real systemd user parser, exact typed start/stop, busy and override denial passed.")
        process=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            assert select.select([process.stdout],[],[],12)[0]
            info=json.loads(process.stdout.readline());assert info["origin"]==f"https://127.0.0.1:{wport}"
            ctx=ssl.create_default_context(cafile=str(wcert))
            route=f"/internal/bench-check/v1/orgs/{org}/events/{event}"
            def call(method,op,body=None,proof=original.decode(),headers=None,tls=ctx):
                c=http.client.HTTPSConnection("127.0.0.1",wport,context=tls,timeout=5)
                try:
                    h={"Authorization":"Bearer "+proof}
                    raw=encode_canonical(body) if body is not None else None
                    if raw is not None:h["Content-Type"]="application/json"
                    h.update(headers or {})
                    c.request(method,route+"/"+op,body=raw,headers=h)
                    res=c.getresponse();return res.status,json.loads(res.read())
                finally:c.close()
            try:call("GET","review",tls=ssl.create_default_context(cafile=str(scert)));raise AssertionError("Wrong CA accepted")
            except ssl.SSLError:pass
            assert call("GET","review",proof=sproof.read_text())[0]==403
            assert call("GET","review",headers={"Origin":"https://example.invalid"})[0]==403
            assert call("GET","review",headers={"Host":"localhost:"+str(wport)})[0]==403
            assert call("GET","activate")[0]==403
            with _locked(bench/"host"/"connected-session.lock"):
                code,data=call("GET","review");assert code==200 and data["value"]["manifest_sha256"]==manifest
                request={"request_id":new_id(),"expected_manifest_sha256":manifest}
                assert call("POST","queue",dict(request,expected_manifest_sha256="0"*64))[0]==503
                code,receipt=call("POST","queue",request);assert code==200 and receipt["value"]["status"]=="queued"
                assert call("POST","queue",request)[1]["value"]==receipt["value"]
                assert call("POST","queue",dict(request,request_id=new_id()))[0]==503
            with _locked(bench/"host"/"update.lock"):
                assert call("GET","review")[0]==503
            wproof.write_bytes(b"synthetic-altered-proof-123456789012345")
            assert call("GET","review")[0]==403
            wproof.write_bytes(original)
            assert call("GET","review")[0]==200
            assert len(WakeMailbox.read_records(bench/"host"))==1
            assert before=={p:digest(p.read_bytes()) for p in protected}
        finally:
            process.terminate();out,err=process.communicate(timeout=10)
            assert original.decode() not in out+err and sproof.read_text() not in out+err
        print("Actual independent TEST persistent wake relay queued one same-ID reviewed normal check without session lease; wrong proof/CA/Host/Origin, stale and busy denied, unchanged journal/stores.")

if __name__=="__main__":run(Path(sys.argv[1]).resolve())
