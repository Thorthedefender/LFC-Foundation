"""Actual signed selected TEST store inventory through an independent loopback TLS read proof."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from hashlib import sha256
import argparse,http.client,json,select,ssl,subprocess,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from selected_credentials_integration import run
from recovery_watcher_integration import witness
from recovery_profile_export_integration import export
from recovery_owner_successor_activation_integration import after
from generation_activation_integration import manifest_at
from selected_browser_recovery_integration import after as browser_recovery
from selected_store_inventory_projection_integration import inspect
from persistent_owner_reports_relay_integration import available_port,certificate
from bench_update.recovery_generation_validation import verify_committed
from bench_update.operator_status import _locked
from stable_test_signing_supervisor_integration import HOST
from lfc_foundation.values import encode_canonical,new_id


def digest(raw):return sha256(raw).hexdigest()
def private(path,raw):path.write_bytes(raw);path.chmod(0o600);return path


def relay(s,active,eid,*,plan=False,owner_consumer=None):
    options=(s.host,s.cache.root,s.cache.key,HOST)
    proof=verify_committed(*options,active,s.evidence,eid)
    profile=s.root/"profile-recovery.json";marker=s.host/"host-binding.json";state=s.host/"state.json"
    watched=[profile,marker,state]+[g/n/(n+".sqlite3") for g in (proof["generation"],proof["source_generation"]) for n in ("staff","reg","website")]
    before={p:digest(p.read_bytes()) for p in watched}
    with TemporaryDirectory(prefix="lfc-selected-store-relay-") as td:
        root=Path(td);org,event=new_id(),new_id()
        items={};ports=set()
        for lane,field in (("status","read_proof"),("reports","report_proof"),("stores","store_proof")):
            directory=root/lane;directory.mkdir(mode=0o700)
            cert,key=certificate(directory,lane)
            token=private(directory/"proof.txt",f"synthetic-private-{lane}-proof-1234567890".encode())
            port=available_port()
            while port in ports:port=available_port()
            ports.add(port)
            config=private(directory/"config.json",encode_canonical({"org_id":org,"event_id":event,"origin":f"https://127.0.0.1:{port}",
                                                               "ca_file":cert.name,field:token.name}))
            items[lane]=(config,cert,key,token,port)
        sc,_,_,st,_=items["status"];rc,report_cert,_,rt,_=items["reports"];ic,cert,key,token,port=items["stores"]
        base=[sys.executable,"-E",str(ROOT/"scripts/operator/benchctl.py"),"--profile",str(profile),"owner-store-inventory-relay",
              "--expected-profile-sha256",digest(profile.read_bytes()),"--store-config",str(ic),"--expected-store-config-sha256",digest(ic.read_bytes()),
              "--store-certificate-sha256",digest(ssl.PEM_cert_to_DER_cert(cert.read_text())),"--store-tls-key",str(key),
              "--status-config",str(sc),"--expected-status-config-sha256",digest(sc.read_bytes()),
              "--report-config",str(rc),"--expected-report-config-sha256",digest(rc.read_bytes()),
              "--expected-host-binding-sha256",digest(marker.read_bytes())]
        for flag in ("--expected-profile-sha256","--expected-store-config-sha256","--store-certificate-sha256",
                     "--expected-status-config-sha256","--expected-report-config-sha256","--expected-host-binding-sha256"):
            bad=base.copy();bad[bad.index(flag)+1]="0"*64
            assert subprocess.run(bad,capture_output=True,timeout=25).returncode==2
        original=token.read_bytes();token.write_bytes(rt.read_bytes())
        assert subprocess.run(base,capture_output=True,timeout=25).returncode==2
        token.write_bytes(original)
        original_cert=cert.read_bytes();cert.write_bytes(report_cert.read_bytes())
        bad=base.copy();bad[bad.index("--store-certificate-sha256")+1]=digest(ssl.PEM_cert_to_DER_cert(cert.read_text()))
        assert subprocess.run(bad,capture_output=True,timeout=25).returncode==2
        cert.write_bytes(original_cert)
        if plan:
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives import serialization
            from base64 import b64encode
            owner=root/"registered";owner.mkdir(mode=0o700)
            rows=[]
            for i,client in enumerate(("windows","android"),10):
                keypair=ec.generate_private_key(ec.SECP256R1())
                spki=keypair.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
                rows.append({"client":client,"device":new_id(),"ipv6":f"fd12::{i}","spki_b64":b64encode(spki).decode()})
            rp=private(owner/"profile.json",encode_canonical({"schema_version":1,"profile":"test","actor":new_id(),"subject":new_id(),
                                                               "org":org,"event":event,"devices":sorted(rows,key=lambda x:x["device"])}))
            output=root/"plan";output.mkdir(mode=0o700)
            cmd=base.copy();cmd[cmd.index("owner-store-inventory-relay")]="owner-registered-store-inventory-plan"
            cmd+=["--registered-profile-root",str(owner),"--registered-profile-sha256",digest(rp.read_bytes()),"--output-dir",str(output)]
            invalid=cmd.copy();invalid[invalid.index("--registered-profile-sha256")+1]="0"*64
            assert subprocess.run(invalid,capture_output=True,timeout=30).returncode==2 and not list(output.iterdir())
            value=json.loads(subprocess.run(cmd,check=True,capture_output=True,timeout=40).stdout)
            assert value["status"]=="reviewed-registered-test-store-inventory-plan-exported" and not value["activated"] and not value["deployment_authorized"]
            raw=Path(value["config"]).read_bytes();assert digest(raw)==value["config_sha256"]
            cap=json.loads(raw)
            assert cap=={"schema_version":1,"profile":"test","org_id":org,"event_id":event,"owner_profile_sha256":digest(rp.read_bytes()),
                         "bench_profile_sha256":digest(profile.read_bytes()),"status_config_sha256":digest(sc.read_bytes()),
                         "report_config_sha256":digest(rc.read_bytes()),"store_config_sha256":digest(ic.read_bytes()),
                         "store_ca_sha256":digest(ssl.PEM_cert_to_DER_cert(cert.read_text())),"host_binding_sha256":digest(marker.read_bytes())}
            for hidden in (str(root).encode(),str(s.root).encode(),original,st.read_bytes(),rt.read_bytes()):assert hidden not in raw
            assert subprocess.run(cmd,capture_output=True,timeout=30).returncode==2
            print("PASS: independently scoped exact registered store inventory capability plan export, wrong profile/overwrite denial, no key/proof/path export",flush=True)
        process=subprocess.Popen(base,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            assert select.select([process.stdout],[],[],40)[0],process.poll()
            assert json.loads(process.stdout.readline())["status"]=="readonly-master-store-inventory-relay"
            ctx=ssl.create_default_context(cafile=str(cert));route=f"/internal/store-inventory/v1/orgs/{org}/events/{event}"
            def request(method="GET",path=route,proof=original.decode(),headers=None):
                conn=http.client.HTTPSConnection("127.0.0.1",port,context=ctx,timeout=20)
                try:
                    conn.request(method,path,headers={"Authorization":"Bearer "+proof,**(headers or {})})
                    response=conn.getresponse();return response.status,json.loads(response.read())
                finally:conn.close()
            code,body=request();assert code==200 and set(body)=={"contract_version","profile","org_id","event_id","host_binding_sha256","bench_profile_sha256","inventory"}
            assert body["host_binding_sha256"]==digest(marker.read_bytes()) and body["bench_profile_sha256"]==digest(profile.read_bytes())
            result=body["inventory"];assert result["status"]=="available" and result["generation"]=="recovery" and result["retained_anchor"]
            assert result["stores"]["staff"]["latest_migration"]==19 and result["stores"]["reg"]["latest_migration"]==14
            assert not result["operations_enabled"] and not result["live_health_checked"]
            for hidden in (str(s.root),s.evidence,eid,manifest_at(active),manifest_at(proof["anchor_release"]),proof["selected_continuity"],original.decode()):
                assert hidden not in json.dumps(body)
            with _locked(s.host/"connected-session.lock"):
                code,body=request();assert code==200 and body["inventory"]["status"]=="busy" and not body["inventory"]["stores"]
            assert request()[1]["inventory"]["status"]=="available"
            if owner_consumer is not None:
                owner_source,candidate,artifact,*portable=owner_consumer
                subprocess.run([sys.executable,str(owner_source/"tests/registered_store_inventory_integration.py"),
                    str(candidate),str(ROOT),str(profile),str(sc),str(rc),str(ic),str(key),digest(marker.read_bytes()),str(artifact),*map(str,portable)],
                    check=True,timeout=240)
            for changes in (dict(proof=st.read_text()),dict(proof=rt.read_text()),dict(path=route+"?raw=true"),
                            dict(path=route.replace(event,new_id())),dict(headers={"Origin":"https://outside.invalid"}),
                            dict(headers={"Host":"localhost"}),dict(headers={"X-Forwarded-For":"127.0.0.1"}),dict(headers={"Content-Length":"0"})):
                assert request(**changes)[0]==403
            assert request(method="POST")[0]==405
            token.write_bytes(b"x"*48)
            assert request()[0]==503
            token.write_bytes(original)
            assert request()[0]==200
        finally:
            process.terminate()
            try:process.wait(timeout=10)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
            assert process.returncode in (0,-15),process.stderr.read()
    assert before=={p:digest(p.read_bytes()) for p in watched}
    print("PASS: actual selected v3 independent literal-loopback store inventory TLS, exact status/report/store proof and pin separation, busy and denied scope no stale rows, unchanged journal/databases",flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("old","anchor","current","target","successor"):parser.add_argument(name,type=Path)
    parser.add_argument("--plan",action="store_true")
    parser.add_argument("--owner-source",type=Path)
    parser.add_argument("--owner-foundation-candidate",type=Path)
    parser.add_argument("--owner-artifact",type=Path)
    args=parser.parse_args()
    old,anchor,current,target,successor=(getattr(args,n).resolve() for n in ("old","anchor","current","target","successor"))
    owner_inputs=(args.owner_source,args.owner_foundation_candidate,args.owner_artifact)
    if any(owner_inputs) and (not all(owner_inputs) or not args.plan):parser.error("Exact reviewed Owner38 witness needs all three options and --plan")
    consumer=None
    if all(owner_inputs):
        consumer=tuple(p.resolve() for p in owner_inputs)
        owner_source,candidate,artifact=consumer
        assert artifact.is_file() and digest(artifact.read_bytes())=="0e486434afd7ac719ccb95d6b1f5b396e5096caf504896b2a96525f417da9332"
        assert subprocess.check_output(["git","-C",str(owner_source),"rev-parse","HEAD"],text=True).strip()=="2cb9a5c2b4e7345f3d8e8511d187b686edc7ab9e"
        assert not subprocess.check_output(["git","-C",str(owner_source),"status","--porcelain"],text=True).strip()
    plan=args.plan
    def selected(s,epoch,active,eid):
        def final(s,epoch,active,eid):
            browser_recovery(s,epoch,active,eid)
            inspect(s,active,eid,True)
            relay(s,active,eid,plan=plan,owner_consumer=consumer)
        import selected_browser_recovery_integration as browser
        with patch.object(browser,"after",side_effect=final):
            after(s,epoch,active,eid,successor)
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
        post_reopen=lambda s,epoch:witness(s,epoch,target,via_cache=True,via_profile_delivery=True,before_activate=export,after=selected))
