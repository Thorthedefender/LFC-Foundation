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
import json,os,sys,shutil
from lfc_foundation.config import Config
from lfc_foundation.security import TlsClientPolicy,TlsServerPolicy
from lfc_foundation.ecosystem.lan_bridge import BenchBinding,NativeBenchBridge
from lfc_foundation.ecosystem.lan_routes import BenchLane
from lfc_foundation.ecosystem.lan_profile import issue,verify
from lfc_foundation.ecosystem.manifest import verify_release,verify_artifacts,verify_compatibility,MAX_MANIFEST
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import new_id

ROLES={"android-attendee":"port_attendee","android-staff":"port_console","android-offline":"port_offline",
       "staff-public":"port_staff_public","website-public":"port_website_public",
       "windows-staff":"port_console","windows-offline":"port_offline","windows-logistics":"port_logistics"}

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
    foundation=work/"foundation18";foundation.mkdir(mode=0o700)
    for lane in ("foundation-legacy-core","foundation-legacy-shared"):
        row=by[lane];copy_verified(cohort,row["name"],foundation,row["sha256"])
    for name in ("manifest.json","manifest.ed25519","test.pub"):
        (foundation/name).write_bytes(read_artifact(trust_files,name,MAX_MANIFEST))
    providers=work/"packages";providers.mkdir(mode=0o700)
    paths=[]
    for lane in ("staff-service","registration-service","website-service"):
        row=by[lane];copy_verified(cohort,row["name"],providers,row["sha256"]);paths.append(providers/row["name"])
    return foundation,paths,release["release_id"]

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
            raise RuntimeError("Synthetic provider startup failed; run isolated diagnostic first.")
        path=root/"ready.json"
        if path.is_file():
            try:
                state=json.loads(path.read_text())
                if set(state["ports"])==set(ROLES):return root,process,state
            except (ValueError,KeyError):pass
        sleep(.1)
    raise RuntimeError("Synthetic provider startup deadline.")

def bridges(cleanup,binding,state,provider_root,ca,private):
    result={}
    for lane in ROLES:
        device=state["android_device"] if lane=="android-offline" else state["windows_device"] if lane=="windows-offline" else None
        server=NativeBenchBridge(Config(profile="test"),binding=binding,lane=BenchLane(lane,state["org"],state["event"],device),
            upstream_port=state["ports"][lane],upstream_tls=TlsClientPolicy(ca_file=provider_root/"provider-ca.pem"),
            client_tls=TlsServerPolicy(ca,private))
        cleanup.enter_context(server);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        def stop(s=server,t=thread):s.shutdown();t.join(3)
        cleanup.callback(stop);result[lane]=server.server_port
    return result

def export_profiles(output,state,ports,key,der,ca,provider_root,lifetime,*,announce=True):
    if output.exists() or output.is_symlink():raise ValueError("Use new output directory.")
    output.mkdir(mode=0o700)
    now=int(time());org,event=state["org"],state["event"]
    fixture_epoch=state["fixture_epoch_base"]+now-state["wall_epoch_base"]
    if not 0<=now-state["wall_epoch_base"]<=1200:raise ValueError("Fixture clock invalid.")
    android={ROLES[k]:ports[k] for k in ("android-attendee","android-staff","android-offline","staff-public","website-public")}
    windows={ROLES[k]:ports[k] for k in ("windows-staff","windows-offline","windows-logistics")}
    for audience,device,values,badge in (
        ("attendee-staff-android",state["android_device"],android,bytes.fromhex(state["badge_public_key"])),
        ("staff-windows",state["windows_device"],windows,None)):
        envelope,fingerprint=issue(Config(profile="test"),audience=audience,org=org,event=event,device=device,ports=values,
             fixture_epoch=fixture_epoch,issued_epoch=now,expires_epoch=now+lifetime,certificate_der=der,key=key,badge_public_key=badge)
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
        print("Only explicitly allowlisted LAN client IPs can connect. Stop with Ctrl+C. This fixture expires automatically.",flush=True)
    return fingerprint

def run_bench(args):
    from native_bench.self_test import self_test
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
        foundation,packages,release_id=stage_cohort(args.cohort.absolute(),args.runtime_trust.absolute(),work,args.manifest_sha256,args.trust_sha256)
        provider_root,process,state=start_child(cleanup,work,foundation,packages,args.lifetime,Path(__file__).resolve().parents[1]/"native_bench_provider.py")
        key,der,ca,private=make_cert(work,binding.bind)
        bridge_start=monotonic()
        ports=bridges(cleanup,binding,state,provider_root,ca,private)
        if args.self_test:
            self_test(state,provider_root,ca,ports,args.android_jar,release_id)
            # Offline signed profile export for the same fixture metadata, no actual private listener.
            probe=work/"profile-probe";probe.mkdir(mode=0o700)
            probe_key,probe_der,probe_ca,_=make_cert(probe,"192.168.1.25")
            output=work/"profile-output"
            fp=export_profiles(output,state,ports,probe_key,probe_der,probe_ca,provider_root,60,announce=False)
            for audience in ("attendee-staff-android","staff-windows"):
                row,_=verify((output/(audience+".json")).read_bytes(),audience=audience,expected_fingerprint=fp,now=int(time()))
                assert row["org"]==state["org"] and row["event"]==state["event"]
                for proof in (output/"PRIVATE-SYNTHETIC-PROOFS").iterdir():
                    assert proof.stat().st_mode&0o077==0 and proof.read_bytes().strip() not in (output/(audience+".json")).read_bytes()
            print("Offline profile issuance verified for both native audiences; not a real private network bind.")
            return
        end=bridge_start+args.lifetime
        remaining=int(end-monotonic())
        if remaining<30:raise RuntimeError("Bench prepare missed lifetime.")
        export_profiles(args.output.absolute(),state,ports,key,der,ca,provider_root,remaining)
        try:
            while process.poll() is None and monotonic()<end:sleep(.25)
        except KeyboardInterrupt:pass
        print("Stopped temporary provider listeners; test data and private key removed. Exported synthetic proofs expire.",flush=True)
