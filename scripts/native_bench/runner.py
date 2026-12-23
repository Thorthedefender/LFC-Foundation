"""Orchestrate verified ephemeral native bench providers and scoped bridge listeners."""
from contextlib import ExitStack
from pathlib import Path
from hashlib import sha256
from time import monotonic,time,sleep
from threading import Thread
from datetime import datetime,timezone,timedelta
from ipaddress import IPv4Address
from tempfile import TemporaryDirectory
from subprocess import Popen,run,TimeoutExpired
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import json,os,sys,shutil,select,stat
from lfc_foundation.config import Config
from lfc_foundation.security import TlsClientPolicy,TlsServerPolicy
from lfc_foundation.ecosystem.lan_bridge import BenchBinding,NativeBenchBridge
from lfc_foundation.ecosystem.lan_routes import BenchLane
from lfc_foundation.ecosystem.lan_profile import issue,verify
from lfc_foundation.ecosystem.lan_native_offers import exact_offers,NativeOfferBench
from lfc_foundation.ecosystem.manifest import verify_release,verify_artifacts,verify_compatibility,MAX_MANIFEST
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import new_id
from native_bench.startup_diagnostics import startup_location

ROLES={"android-attendee":"port_attendee","android-staff":"port_console","android-offline":"port_offline",
       "staff-public":"port_staff_public","website-public":"port_website_public",
       "windows-staff":"port_console","windows-offline":"port_offline","windows-logistics":"port_logistics",
       "android-owner":"port_owner","windows-owner":"port_owner"}
PROVIDER_ROLES=set(ROLES)-{"android-owner","windows-owner"}

def copy_verified(src,name,dest,digest):
    raw=read_artifact(src,name)
    if sha256(raw).hexdigest()!=digest:raise ValueError("Source artifact changed.")
    (dest/name).write_bytes(raw)

def stage_cohort(cohort,trust_files,work,expected_manifest,expected_key):
    raw=read_artifact(cohort,"manifest.json",MAX_MANIFEST);pub=read_artifact(cohort,"test-public-key.bin",32)
    if sha256(raw).hexdigest()!=expected_manifest or sha256(pub).hexdigest()!=expected_key:raise ValueError("Pinned signed source manifest/key mismatch.")
    release=verify_release(raw,read_artifact(cohort,"manifest.ed25519",64),pub,channel="development-test",host_platform="linux-armv7-cpython313")
    verify_compatibility(read_artifact(cohort,"compatibility.json",MAX_MANIFEST),release)
    verify_artifacts(cohort,release)
    by={r["id"]:r for r in release["artifacts"]}
    def stage_foundation(label,lanes,trust):
        dest=work/label;dest.mkdir(mode=0o700)
        for lane in lanes:
            row=by[lane];copy_verified(cohort,row["name"],dest,row["sha256"])
        for name in ("manifest.json","manifest.ed25519","test.pub"):
            (dest/name).write_bytes(read_artifact(trust,name,MAX_MANIFEST))
        return dest
    foundation=stage_foundation("foundation18",("foundation-legacy-core","foundation-legacy-shared"),trust_files)
    foundation21=stage_foundation("foundation21",("foundation-core","foundation-shared"),trust_files.parent/"dev21")
    providers=work/"packages";providers.mkdir(mode=0o700)
    paths=[]
    for lane in ("staff-service","registration-service","website-service","owner-service"):
        row=by[lane]
        if lane=="owner-service" and row["version"]!="0.1.0-dev.15":raise ValueError("Local owner proof renewal and ARM313 owner status service dev15 with exact Staff22 summary and bounded host diagnostics required.")
        copy_verified(cohort,row["name"],providers,row["sha256"]);paths.append(providers/row["name"])
    return foundation,foundation21,paths,release

def make_cert(root,host):
    now=datetime.now(timezone.utc)
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"LFC disposable native test bench")])
    cert=(x509.CertificateBuilder().issuer_name(name).subject_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(hours=1))
          .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
          .add_extension(x509.SubjectAlternativeName([x509.IPAddress(IPv4Address(host))]),critical=False).sign(key,hashes.SHA256()))
    pub=root/"bench-ca.pem";private=root/"bench-key.pem"
    pub.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    fd=os.open(private,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"wb") as out:out.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    return key,cert.public_bytes(serialization.Encoding.DER),pub,private

def start_child(cleanup,work,foundation,packages,lifetime,script):
    root=work/"provider";root.mkdir(mode=0o700)
    log=cleanup.enter_context((root/"child-log.txt").open("w"))
    env=dict(os.environ,PYTHONPATH=os.pathsep.join(str(p) for p in packages),PYTHONDONTWRITEBYTECODE="1")
    process=Popen([sys.executable,str(script),"--root",str(root),"--foundation",str(foundation),"--lifetime",str(lifetime+60)],env=env,stdout=log,stderr=log)
    def stop():
        if process.poll() is None:
            process.terminate()
            try:process.wait(timeout=15)
            except TimeoutExpired:process.kill();process.wait(timeout=3)
    cleanup.callback(stop)
    deadline=monotonic()+120
    while monotonic()<deadline:
        if process.poll() is not None:
            # Fixture code has no request logging; disclose no proof content.
            raise RuntimeError("Synthetic provider startup failed. " + startup_location(root/"child-log.txt"))
        path=root/"ready.json"
        if path.is_file():
            try:
                state=json.loads(path.read_text())
                if set(state["ports"])==PROVIDER_ROLES:return root,process,state
            except (ValueError,KeyError):pass
        sleep(.1)
    raise RuntimeError("Synthetic provider startup deadline.")

def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:process.wait(timeout=20)
        except TimeoutExpired:process.kill();process.wait(timeout=3)

def start_summary(cleanup,work,provider_root,foundation21,packages,lifetime):
    root=work/"summary";root.mkdir(mode=0o700)
    log=cleanup.enter_context((root/"child-log.txt").open("w"))
    env=dict(os.environ,PYTHONPATH=os.pathsep.join(str(p) for p in (packages[0],packages[1],packages[3])),PYTHONDONTWRITEBYTECODE="1")
    process=Popen([sys.executable,str(Path(__file__).resolve().parents[1]/"native_bench_summary.py"),"--root",str(root),"--provider-root",str(provider_root),"--foundation",str(foundation21),"--lifetime",str(lifetime+60)],env=env,stdout=log,stderr=log)
    cleanup.callback(stop_process,process)
    end=monotonic()+60
    while monotonic()<end:
        if process.poll() is not None:raise RuntimeError("Owning summary provider startup failed. " + startup_location(root/"child-log.txt"))
        path=root/"summary.json"
        if path.is_file():
            try:
                data=json.loads(path.read_text())
                if set(data)=={"org_id","event_id","ca_file","staff_origin","reg_origin","staff_proof","reg_proof"}:return path,process
            except (OSError,ValueError):pass
        sleep(.1)
    raise RuntimeError("Owning summary provider startup deadline.")

def start_owner(cleanup,work,provider_root,foundation21,owner_package,summary,proof_directory,state,update_status):
    root=work/"owner";root.mkdir(mode=0o700)
    config=root/"config.json";config.write_text('{"schema_version":1,"profile":"test","log_level":"INFO"}')
    log=cleanup.enter_context((root/"child-log.txt").open("w"))
    env=dict(os.environ,PYTHONDONTWRITEBYTECODE="1")
    env.pop("PYTHONPATH",None)
    args=[sys.executable,str(owner_package),"--foundation-candidate",str(foundation21),"--config",str(config),
          "--test-tls-cert",str(provider_root/"provider-ca.pem"),"--test-tls-key",str(provider_root/"provider-key.pem"),
          "--test-summary-config",str(summary),"--test-update-status-config",str(update_status),"--test-proof-directory",str(proof_directory),"owner-fixture"]
    process=Popen(args,env=env,stdout=-1,stderr=log,text=True,cwd=root)
    cleanup.callback(stop_process,process)
    if not select.select([process.stdout],[],[],90)[0]:raise RuntimeError("Owner provider startup deadline")
    meta=json.loads(process.stdout.readline())
    if (meta.get("org_id"),meta.get("event_id"))!=(state["org"],state["event"]) or meta.get("local_proof_refresh") is not True or meta.get("host")!="127.0.0.1" or meta.get("profile")!="test":
        raise ValueError("Owner provider scope mismatch")
    port=meta.get("port")
    if type(port) is not int or not 1<=port<=65535:raise ValueError("Owner provider port invalid")
    for lane in ("android","windows"):
        name=proof_directory/(lane+"-test-proof.txt")
        if Path(meta["proof_files"][lane])!=name:raise ValueError("Owner proof publication path mismatch")
        info=name.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:raise ValueError("Unsafe local synthetic owner proof")
        state[lane+"_owner_device"]=new_id();state["ports"][lane+"-owner"]=port
    return process

def bridges(cleanup,binding,state,provider_root,ca,private):
    result={}
    for lane in ROLES:
        device=state["android_device"] if lane=="android-offline" else state["windows_device"] if lane=="windows-offline" else state[lane.split("-")[0]+"_owner_device"] if lane.endswith("-owner") else None
        server=NativeBenchBridge(Config(profile="test"),binding=binding,lane=BenchLane(lane,state["org"],state["event"],device),
            upstream_port=state["ports"][lane],upstream_tls=TlsClientPolicy(ca_file=provider_root/"provider-ca.pem"),
            client_tls=TlsServerPolicy(ca,private))
        cleanup.enter_context(server);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        def stop(s=server,t=thread):s.shutdown();t.join(3)
        cleanup.callback(stop);result[lane]=server.server_port
    return result

def export_profiles(output,state,ports,key,der,ca,provider_root,lifetime,*,announce=True,update=None):
    # The owner child has already created its proof files in the fresh output directory.
    if not output.is_dir() or output.is_symlink() or set(p.name for p in output.iterdir())!={"OWNER-SYNTHETIC-PROOFS"}:raise ValueError("Fresh private owner-profile output directory required.")
    now=int(time());org,event=state["org"],state["event"]
    fixture_epoch=state["fixture_epoch_base"]+now-state["wall_epoch_base"]
    if not 0<=now-state["wall_epoch_base"]<=1200:raise ValueError("Fixture clock invalid.")
    android={ROLES[k]:ports[k] for k in ("android-attendee","android-staff","android-offline","staff-public","website-public")}
    windows={ROLES[k]:ports[k] for k in ("windows-staff","windows-offline","windows-logistics")}
    for audience,device,values,badge,epoch in (
        ("attendee-staff-android",state["android_device"],android,bytes.fromhex(state["badge_public_key"]),fixture_epoch),
        ("staff-windows",state["windows_device"],windows,None,fixture_epoch),
        ("owner-android",state["android_owner_device"],{"port_owner":ports["android-owner"]},None,now),
        ("owner-windows",state["windows_owner_device"],{"port_owner":ports["windows-owner"]},None,now)):
        envelope,fingerprint=issue(Config(profile="test"),audience=audience,org=org,event=event,device=device,ports=values,
             fixture_epoch=epoch,issued_epoch=now,expires_epoch=now+lifetime,certificate_der=der,key=key,badge_public_key=badge,update=update)
        verify(envelope,audience=audience,expected_fingerprint=fingerprint,now=now)
        (output/(audience+".json")).write_bytes(envelope)
    shutil.copyfile(ca,output/"public-test-ca.pem")
    private_out=output/"PRIVATE-SYNTHETIC-PROOFS";private_out.mkdir(mode=0o700)
    for name in ("android-attendee","android-staff","android-reg-staff","windows-staff","windows-reg-staff"):
        val=(provider_root/"proofs"/(name+".txt")).read_bytes()
        fd=os.open(private_out/(name+".txt"),os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"wb") as f:f.write(val)
    if announce:
        print("LFC SYNTHETIC BENCH — no production or real payments.",flush=True)
        print("Independently compare this public CA SHA-256 in the apps:",fingerprint,flush=True)
        print("Public profile files and separate short-lived synthetic proof files:",output,flush=True)
        print("Owner synthetic proofs are in OWNER-SYNTHETIC-PROOFS. Before owner enrollment or fresh operation approval, explicitly create a private empty refresh-android or refresh-windows file in that directory, then reconnect with the new proof.",flush=True)
        print("Owner host updater status is the verified disposable diagnostic journal; not connected service live health.",flush=True)
        if update:print("Native update offers: explicit signed synthetic baseline dev.0 and staging only. No installation.",flush=True)
        print("Only explicitly allowlisted LAN client IPs can connect. Stop with Ctrl+C. This fixture expires automatically.",flush=True)
    return fingerprint

def run_bench(args):
    from native_bench.self_test import self_test,verify_runtime_offer_profiles
    binding=BenchBinding("127.0.0.1",("127.0.0.1",),args.lifetime,True) if args.self_test else BenchBinding(args.bind,tuple(args.client),args.lifetime)
    if not 60<=args.lifetime<=900:raise ValueError("Test duration 60–900 seconds.")
    if not args.self_test:
        from bench_preflight import probe
        host=probe(Path.cwd())
        if host["candidate_host_platform"]!="linux-armv7-cpython313":raise ValueError("Physical Pi ARM313 target required.")
        if args.output is None:raise ValueError("Explicit new profile output directory required.")
    if os.geteuid()==0:raise ValueError("Run as ordinary user, never sudo.")
    with TemporaryDirectory(prefix="lfc-native-bench-") as temp,ExitStack() as cleanup:
        work=Path(temp)
        foundation,foundation21,packages,release=stage_cohort(args.cohort.absolute(),args.runtime_trust.absolute(),work,args.manifest_sha256,args.trust_sha256)
        offers=exact_offers(args.cohort.absolute(),args.manifest_sha256,args.trust_sha256,args.p256_sha256) if args.p256_sha256 else None
        from native_bench.update_status import activate_diagnostic,serve_status
        if not args.self_test:print("First: isolated signed diagnostic activation; no production or installed services.",flush=True)
        prepared=activate_diagnostic(work,args.cohort.absolute(),release,make_cert)
        if not args.self_test:print("Diagnostic services stopped; read-only committed test journal retained for the owner workspace.",flush=True)
        provider_root,process,state=start_child(cleanup,work,foundation,packages[:3],args.lifetime,Path(__file__).resolve().parents[1]/"native_bench_provider.py")
        summary,summary_process=start_summary(cleanup,work,provider_root,foundation21,packages,args.lifetime)
        output=work/"profile-output" if args.self_test else args.output.absolute()
        if output.exists() or output.is_symlink():raise ValueError("Use a fresh local test output directory.")
        output.mkdir(mode=0o700);proof_directory=output/"OWNER-SYNTHETIC-PROOFS";proof_directory.mkdir(mode=0o700)
        update_status=serve_status(cleanup,prepared,state["org"],state["event"])
        owner_process=start_owner(cleanup,work,provider_root,foundation21,packages[3],summary,proof_directory,state,update_status)
        key,der,ca,private=make_cert(work,binding.bind)
        bridge_start=monotonic()
        ports=bridges(cleanup,binding,state,provider_root,ca,private)
        offer_server=None;update=None
        if offers is not None:
            offer_server=cleanup.enter_context(NativeOfferBench(Config(profile="test"),binding=binding,offers=offers,tls=TlsServerPolicy(ca,private)))
            offer_thread=Thread(target=offer_server.serve_forever,daemon=True);offer_thread.start()
            def stop_offer():offer_server.shutdown();offer_thread.join(3)
            cleanup.callback(stop_offer);update=offer_server.profile_fields()
        if args.self_test:
            if offer_server is not None:
                from native_bench.offer_probe import verify_offer_listener
                verify_offer_listener(offer_server,ca,release)

            self_test(state,provider_root,ca,ports,args.android_jar,args.owner_jar,proof_directory,release["release_id"])
            # Offline signed profile export for the same fixture metadata, no actual private listener.
            probe=work/"profile-probe";probe.mkdir(mode=0o700)
            probe_key,probe_der,probe_ca,_=make_cert(probe,"192.168.1.25")
            fp=export_profiles(output,state,ports,probe_key,probe_der,probe_ca,provider_root,60,announce=False,update=update)
            for audience in ("attendee-staff-android","staff-windows","owner-android","owner-windows"):
                row,_=verify((output/(audience+".json")).read_bytes(),audience=audience,expected_fingerprint=fp,now=int(time()))
                assert row["org"]==state["org"] and row["event"]==state["event"]
                if update:assert row["schema_version"]==2 and all(row[k]==v for k,v in update.items())
                for proof in (*list((output/"PRIVATE-SYNTHETIC-PROOFS").iterdir()),*list((output/"OWNER-SYNTHETIC-PROOFS").iterdir())):
                    assert proof.stat().st_mode&0o077==0 and proof.read_bytes().strip() not in (output/(audience+".json")).read_bytes()
            verify_runtime_offer_profiles(output,fp,update,args.android_jar,args.owner_jar)
            print("Offline profile issuance verified for all four native audiences; not a real private network bind.")
            return
        end=bridge_start+args.lifetime
        remaining=int(min(end-monotonic(),offer_server.expires-monotonic()) if offer_server else end-monotonic())
        if remaining<30:raise RuntimeError("Bench prepare missed lifetime.")
        export_profiles(output,state,ports,key,der,ca,provider_root,remaining,update=update)
        try:
            while all(p.poll() is None for p in (process,summary_process,owner_process)) and monotonic()<end:sleep(.25)
        except KeyboardInterrupt:pass
        print("Stopped temporary provider listeners; test data and private key removed. Exported synthetic proofs expire.",flush=True)
