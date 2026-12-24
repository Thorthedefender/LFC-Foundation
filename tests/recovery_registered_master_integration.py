"""Read-only registered Master status/diagnostics against exact selected v3 TEST host."""
from base64 import b64encode
from hashlib import sha256
from pathlib import Path
from threading import Thread
from tempfile import TemporaryDirectory
import json,os,socket,ssl,subprocess,sys,urllib.request,urllib.error
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from selected_credentials_integration import run
from recovery_watcher_integration import witness
from recovery_profile_export_integration import export
from persistent_owner_status_relay_integration import certificate
from generation_activation_integration import state_at,manifest_at
from bench_update.recovery_generation_validation import verify_committed
from stable_test_signing_supervisor_integration import HOST
from bench_update.operator_status import _locked
from bench_profile import profile_digest,load_profile
from lfc_foundation.values import encode_canonical,new_id

OWNER_SHA="b8e90b513b21b0f1dc837bebeea98e062ad0098e"
OWNER_ARTIFACT_SHA="7e0dc411a061d459d7eef93b7ad9fa96ea377bedf3681eee3acde0c235179649"
ANDROID_PORTABLE_SHA="fb08f7f379f2ccbbdc5c54f1f904f3b58e3cc1a7ff6d164cc3116dadae3dc989"
def digest(raw):return sha256(raw).hexdigest()
def private(path,raw):path.write_bytes(raw);path.chmod(0o600);return path


def after(s,epoch,selected,eid,owner,jar):
    profile_path=s.root/"profile-recovery.json"
    reviewed=load_profile(profile_path)
    assert reviewed.recovery_sha==eid and reviewed.migration_sha==s.evidence
    # The actual v2 recovery profile and selected journal back a separate
    # private status relay, even while ordinary owning sessions hold a lease.
    state=state_at(s.host);sequence=int(state["current"].split("-")[1])
    source=[s.generation/n/(n+".sqlite3") for n in ("staff","reg","website")]
    active=verify_committed(s.host,s.cache.root,s.cache.key,HOST,selected,s.evidence,eid)["generation"]
    source.extend(active/n/(n+".sqlite3") for n in ("staff","reg","website"))
    tracked=[s.host/"state.json",s.host/"host-binding.json",profile_path,*source]
    before={p:digest(p.read_bytes()) for p in tracked}
    with TemporaryDirectory(prefix="lfc-v3-master-status-") as td:
        root=Path(td);status_root=root/"status";status_root.mkdir(mode=0o700)
        ca,tls=certificate(status_root,"status")
        proof=private(status_root/"proof.txt",b"synthetic-v3-master-read-only-proof-1234567890")
        org,event=new_id(),new_id()
        with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        origin=f"https://127.0.0.1:{port}"
        config=private(status_root/"config.json",encode_canonical({"org_id":org,"event_id":event,"origin":origin,
                        "ca_file":ca.name,"read_proof":proof.name}))
        pin=digest(config.read_bytes());cert_sha=digest(ssl.PEM_cert_to_DER_cert(ca.read_text()))
        common=[sys.executable,"-E",str(ROOT/"scripts/operator/benchctl.py"),"--profile",str(profile_path)]
        flags=["--expected-profile-sha256",profile_digest(profile_path),"--status-config",str(config),
               "--expected-status-config-sha256",pin,"--status-certificate-sha256",cert_sha,"--status-tls-key",str(tls)]
        command=common+["owner-status-relay",*flags]
        # Public registered scope only; no real ULA configuration or keys.
        registered=root/"registered";registered.mkdir(mode=0o700)
        rows=[]
        for i,client in enumerate(("windows","android"),10):
            pair=ec.generate_private_key(ec.SECP256R1())
            rows.append({"client":client,"device":new_id(),"ipv6":f"fd12::{i}",
                         "spki_b64":b64encode(pair.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode()})
        rd=private(registered/"profile.json",encode_canonical({"schema_version":1,"profile":"test","actor":new_id(),
                   "subject":new_id(),"org":org,"event":event,"devices":sorted(rows,key=lambda r:r["device"])}))
        out=root/"diagnostics";out.mkdir(mode=0o700)
        plan=common+["owner-diagnostics-plan",*flags,"--registered-profile-root",str(registered),
                    "--registered-profile-sha256",digest(rd.read_bytes()),"--output-dir",str(out)]
        bad=plan.copy();bad[bad.index("--expected-profile-sha256")+1]="0"*64
        assert subprocess.run(bad,capture_output=True,timeout=25).returncode==2
        result=json.loads(subprocess.run(plan,check=True,capture_output=True,timeout=40).stdout)
        assert result["status"]=="reviewed-registered-test-diagnostics-plan-exported" and not result["activated"]
        assert subprocess.run(plan,capture_output=True,timeout=25).returncode==2
        proc=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            from select import select
            assert select([proc.stdout],[],[],30)[0]
            assert json.loads(proc.stdout.readline())["status"]=="readonly-master-status-relay"
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca))))
            route=f"/internal/update-status/v1/orgs/{org}/events/{event}"
            def request(token=proof.read_text(),headers=None):
                q=urllib.request.Request(origin+route,headers={"Authorization":"Bearer "+token,**(headers or {})})
                try:
                    with opener.open(q,timeout=6) as r:return r.status,json.load(r)
                except urllib.error.HTTPError as r:return r.code,json.load(r)
            with _locked(s.host/"connected-session.lock"):
                code,value=request();assert code==200 and value["update"]["current"]["sequence"]==sequence
                assert value["update"]["current"]["components"]["owner-service"]=="0.1.0-dev.36"
                assert value["update"]["current"]["components"]["website-service"]=="0.1.0-dev.38"
                assert not value["update"]["live_health_verified"]
                flat=json.dumps(value);assert all(v not in flat for v in (str(s.root),eid,s.evidence,proof.read_text()))
                with _locked(s.host/"update.lock"):
                    code,value=request();assert code==200 and value["update"]["status"]=="busy" and value["update"]["current"] is None
                assert request()[1]["update"]["status"]=="available"
            assert request("x"*43)[0]==403 and request(headers={"Origin":"https://outside.invalid"})[0]==403
        finally:
            proc.terminate()
            try:proc.wait(timeout=10)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
            assert proc.returncode in (0,-15),proc.stderr.read()
        print("PASS: actual recovery-profile Master status relay and diagnostics plan, current cohort, busy lease, no credential evidence leak or host mutation",flush=True)
        # Use exact pinned Master source + Owner36 service and Android20
        # portable Java bytes, actual TLS and P256 with only observed-peer
        # simulation (never an actual ULA or physical device operation).
        assert subprocess.check_output(["git","-C",str(owner),"rev-parse","HEAD"],text=True).strip()==OWNER_SHA
        assert not subprocess.check_output(["git","-C",str(owner),"status","--porcelain"],text=True).strip()
        # The registered service's existing private-root guard correctly
        # rejects running from within the host data root. Use the independently
        # verified identical signed cache release, which is disjoint, not
        # a copied/unverified executable or relaxed root guard.
        row=s.cache.state();assert row["manifest_sha256"]==manifest_at(selected)
        cached=s.cache.releases/row["release"]
        assert s.host not in cached.parents and manifest_at(cached)==manifest_at(selected)
        s.cache._verified(cached)
        artifact=cached/"lfc-thor-master-control-panel-0.1.0-dev.36.pyz"
        assert digest(artifact.read_bytes())==OWNER_ARTIFACT_SHA and digest(jar.read_bytes())==ANDROID_PORTABLE_SHA
        classes=root/"classes";classes.mkdir()
        subprocess.run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-Xlint:all","-Werror","-cp",str(jar),"-d",str(classes),
                        str(owner/"tests/RegisteredOwnerDiagnosticsAndroidProbe.java")],check=True,timeout=60)
        subprocess.run([sys.executable,str(owner/"tests/registered_diagnostics.py"),str(cached),str(artifact),str(s.host)],
                       env={**os.environ,"LFC_REGISTERED_DIAGNOSTICS_JAVA_CP":os.pathsep.join((str(classes),str(jar)))},
                       check=True,timeout=180)
    assert before=={p:digest(p.read_bytes()) for p in tracked}
    print("PASS: exact selected recovery host, registered Master P256/MFA/TLS for both scopes and real portable Android20 diagnostics, no production/physical network change",flush=True)


if __name__=="__main__":
    old,anchor,current,target,owner,jar=map(lambda p:Path(p).resolve(),sys.argv[1:])
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
        post_reopen=lambda s,epoch:witness(s,epoch,target,via_cache=True,via_profile_delivery=True,before_activate=export,
                                         after=lambda s,epoch,selected,eid:after(s,epoch,selected,eid,owner,jar)))
