"""Actual signed local TEST host independent redacted reports relay."""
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
from bench_update.reports import BenchReportLog,release_details
from lfc_foundation.ecosystem.manifest import parse_release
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

def run(recipe,owner_probe=None,owner_artifact=None,portable_args=()):
    with TemporaryDirectory(prefix="lfc-persistent-reports-") as td:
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
        wake= root/"reports";wake.mkdir(mode=0o700)
        scert,skey=certificate(status,"status");wcert,wkey=certificate(wake,"reports")
        sproof=status/"proof.txt";wproof=wake/"proof.txt"
        sproof.write_text("synthetic-read-status-proof-1234567890");wproof.write_text("synthetic-report-read-proof-1234567890")
        sproof.chmod(0o600);wproof.chmod(0o600)
        org,event=new_id(),new_id();sport,wport=available_port(),available_port()
        while wport==sport:wport=available_port()
        sconfig=status/"gateway.json";wconfig=wake/"gateway.json"
        for config,ca,proof,port,field in ((sconfig,scert,sproof,sport,"read_proof"),(wconfig,wcert,wproof,wport,"report_proof")):
            config.write_bytes(encode_canonical({"org_id":org,"event_id":event,"ca_file":ca.name,"origin":f"https://127.0.0.1:{port}",field:proof.name}))
            config.chmod(0o600)

        marker=bench/"host"/"host-binding.json"
        cmd=[sys.executable,"-E",str(ROOT/"scripts/operator/benchctl.py"),"--profile",str(profile),"owner-reports-relay",
             "--expected-profile-sha256",digest(profile.read_bytes()),"--report-config",str(wconfig),
             "--expected-report-config-sha256",digest(wconfig.read_bytes()),"--report-certificate-sha256",digest(ssl.PEM_cert_to_DER_cert(wcert.read_text())),
             "--report-tls-key",str(wkey),"--status-config",str(sconfig),"--expected-status-config-sha256",digest(sconfig.read_bytes()),
             "--expected-host-binding-sha256",digest(marker.read_bytes())]
        for flag in ("--expected-report-config-sha256","--expected-status-config-sha256","--expected-host-binding-sha256","--report-certificate-sha256"):
            bad=cmd.copy();bad[bad.index(flag)+1]="0"*64
            assert subprocess.run(bad,capture_output=True,timeout=30).returncode==2
        original=wproof.read_bytes();wproof.write_bytes(sproof.read_bytes())
        assert subprocess.run(cmd,capture_output=True,timeout=30).returncode==2
        wproof.write_bytes(original)
        log=BenchReportLog(bench/"cache"/"reports")
        log.append("host-updater",HOST,"rollback-verified",release_details(parse_release((release/"manifest.json").read_bytes())))
        protected=[bench/"host"/"state.json",marker,profile,*(bench/"runtime"/s/(s+".sqlite3") for s in ("staff","reg","website")),*log.root.glob("report-*.json")]
        before={p:digest(p.read_bytes()) for p in protected}
        out=root/"unit-export";out.mkdir(mode=0o700)
        plan_cmd=cmd.copy();plan_cmd[plan_cmd.index("owner-reports-relay")]="owner-reports-service-plan"
        result=json.loads(subprocess.run(plan_cmd+["--output-dir",str(out)],check=True,capture_output=True,timeout=30).stdout)
        assert result["status"]=="reviewed-owner-reports-unit-exported" and not result["installed"]
        unit=out/result["name"];assert digest(unit.read_bytes())==result["unit_sha256"]
        assert original not in unit.read_bytes() and sproof.read_bytes() not in unit.read_bytes()
        assert subprocess.run(plan_cmd+["--output-dir",str(out)],capture_output=True,timeout=30).returncode==2
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        from base64 import b64encode
        owner=root/"registered";owner.mkdir(mode=0o700)
        rows=[{"client":c,"device":new_id(),"ipv6":f"fd12::{i}","spki_b64":b64encode(ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode()} for i,c in enumerate(("windows","android"),10)]
        public_profile=owner/"profile.json";public_profile.write_bytes(encode_canonical({"schema_version":1,"profile":"test",
            "actor":new_id(),"subject":new_id(),"org":org,"event":event,"devices":sorted(rows,key=lambda x:x["device"])}));public_profile.chmod(0o600)
        plan_out=root/"report-plan";plan_out.mkdir(mode=0o700)
        registered=cmd.copy();registered[registered.index("owner-reports-relay")]="owner-registered-reports-plan"
        registered+=["--registered-profile-root",str(owner),"--registered-profile-sha256",digest(public_profile.read_bytes()),"--output-dir",str(plan_out)]
        bad=registered.copy();bad[bad.index("--registered-profile-sha256")+1]="0"*64
        assert subprocess.run(bad,capture_output=True,timeout=30).returncode==2
        plan=json.loads(subprocess.run(registered,check=True,capture_output=True,timeout=30).stdout)
        assert not plan["activated"] and plan["status"]=="reviewed-registered-test-reports-plan-exported"
        data=Path(plan["config"]).read_bytes();assert digest(data)==plan["config_sha256"] and original not in data and str(root).encode() not in data
        assert subprocess.run(registered,capture_output=True,timeout=30).returncode==2
        proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            assert select.select([proc.stdout],[],[],30)[0]
            assert json.loads(proc.stdout.readline())["status"]=="readonly-master-reports-relay"
            ctx=ssl.create_default_context(cafile=str(wcert))
            route=f"/internal/update-reports/v1/orgs/{org}/events/{event}"
            def request(method="GET",path=route,token=original.decode(),headers=None):
                con=http.client.HTTPSConnection("127.0.0.1",wport,context=ctx,timeout=8)
                try:
                    con.request(method,path,headers={"Authorization":"Bearer "+token,**(headers or {})})
                    r=con.getresponse();return r.status,json.loads(r.read()) if method!="HEAD" else None
                finally:con.close()
            with _locked(bench/"host"/"connected-session.lock"):
                code,body=request();assert code==200,body
                assert set(body)=={"contract_version","profile","org_id","event_id","host_binding_sha256","bench_profile_sha256","reports"}
                assert body["host_binding_sha256"]==digest(marker.read_bytes()) and body["bench_profile_sha256"]==digest(profile.read_bytes())
                snapshot=body["reports"];assert snapshot["status"]=="available"
                assert not snapshot["operations_enabled"] and not snapshot["live_health_verified"]
                assert snapshot["rows"][-1]["code"]=="UPDATE_ROLLBACK_VERIFIED" and snapshot["rows"][-1]["release_sequence"]==1
                assert str(root) not in json.dumps(body) and original.decode() not in json.dumps(body)
                with _locked(log.root/".report.lock"):
                    assert request()[1]["reports"]["status"]=="busy" and not request()[1]["reports"]["rows"]
                with _locked(bench/"host"/"update.lock"):
                    assert request()[1]["reports"]["status"]=="busy" and not request()[1]["reports"]["rows"]
                assert request()[1]["reports"]["status"]=="available"
            for invalid in (dict(token=sproof.read_text()),dict(path=route+"?raw=true"),dict(path=route.replace(event,new_id())),
                            dict(headers={"Origin":"https://outside.invalid"}),dict(headers={"Host":"localhost"}),
                            dict(headers={"Content-Length":"0"}),dict(headers={"X-Forwarded-Proto":"https"})):
                assert request(**invalid)[0]==403,invalid
            assert request(method="POST")[0]==405
            wproof.write_bytes(b"x"*48);assert request()[0]==503;wproof.write_bytes(original)
            assert request()[0]==200
            if owner_probe is not None:
                assert owner_artifact is not None
                status_cmd=[sys.executable,"-E",str(ROOT/"scripts/operator/benchctl.py"),"--profile",str(profile),
                    "owner-status-relay","--expected-profile-sha256",digest(profile.read_bytes()),"--status-config",str(sconfig),
                    "--expected-status-config-sha256",digest(sconfig.read_bytes()),"--status-certificate-sha256",
                    digest(ssl.PEM_cert_to_DER_cert(scert.read_text())),"--status-tls-key",str(skey)]
                other=subprocess.Popen(status_cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                try:
                    assert select.select([other.stdout],[],[],30)[0]
                    assert json.loads(other.stdout.readline())["status"]=="readonly-master-status-relay"
                    subprocess.run([sys.executable,"-E",str(owner_probe),str(release),str(owner_artifact),str(ROOT),
                        str(profile),str(wconfig),str(wkey),str(sconfig),digest(marker.read_bytes()),*map(str,portable_args)],
                        check=True,timeout=750)
                finally:
                    other.terminate();other.wait(timeout=10)
            assert before=={p:digest(p.read_bytes()) for p in protected}
        finally:
            proc.terminate()
            try:proc.wait(timeout=10)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
            assert proc.returncode in (0,-15),proc.stderr.read()
        print("PASS: exact signed TEST host reports via separate pinned TLS/proof, fixed route, busy lock and rejected scope/header/mutation, journal/stores/reports unchanged.")

if __name__=="__main__":run(Path(sys.argv[1]).resolve(),*(Path(x).resolve() for x in sys.argv[2:4]),portable_args=tuple(Path(x).resolve() for x in sys.argv[4:]))
