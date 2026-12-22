"""Actual signed seven-repository synthetic releases: HTTPS pull, push, failure and recovery."""
from datetime import datetime,timezone
from hashlib import sha256
from http.server import HTTPServer,BaseHTTPRequestHandler
from pathlib import Path
from threading import Thread,Event
from time import time
from zipfile import ZipFile,ZipInfo
import json,os,re,ssl,subprocess,tempfile,unittest,urllib.request,urllib.error
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lfc_foundation.config import Config
from lfc_foundation.security import SecretValue,TlsClientPolicy,TlsServerPolicy
from lfc_foundation.values import new_id,format_timestamp
from lfc_foundation.ecosystem.manifest import LANES,build_release,sign_release,verify_release,verify_artifacts,compatibility_evidence,verify_compatibility,ReleaseError
from lfc_foundation.ecosystem.transport import FixedTlsSource
from lfc_foundation.ecosystem.engine import HostUpdater
from lfc_foundation.ecosystem.fixture import FixtureRuntime
from lfc_foundation.ecosystem.signal import TestSignalServer
from lfc_foundation.ecosystem.status_server import TestStatusServer
from lfc_foundation.ecosystem.pull import PullPolicy,run_periodic_pull,_next_delay
from lfc_foundation.ecosystem.native import verify_native_offer
from lfc_foundation.ecosystem.offer import check_native_metadata,inspect_native_metadata
from lfc_foundation.values import decode_canonical,encode_canonical


class Crash(BaseException):pass


class UpdateTests(unittest.TestCase):
    def test_periodic_backoff_policy(self):
        policy=PullPolicy(3,20)
        failures=0
        for expected in (6,12,20,20):
            delay,failures=_next_delay("preflight-denied",policy,failures)
            self.assertEqual(delay,expected)
        self.assertEqual(_next_delay("current",policy,failures),(3,0))
        self.assertEqual(_next_delay("manual-recovery-required",policy,failures),(None,failures))
        for args in ((0,10),(20,10),(1,86401),(True,10)):
            with self.assertRaises(ValueError):PullPolicy(*args)

    def test_native_offer_staging_only(self):
        with tempfile.TemporaryDirectory(prefix="lfc-native-offer-") as temp:
            root=Path(temp);private=Ed25519PrivateKey.generate();pub=private.public_key().public_bytes_raw()
            components={}
            for lane,(_,extension,_) in LANES.items():
                name=lane+"."+extension;path=root/name
                if extension=="exe":
                    data=bytearray(80);data[:2]=b"MZ";data[60:64]=(64).to_bytes(4,"little");data[64:70]=b"PE\0\0\x64\x86";path.write_bytes(data)
                elif extension=="apk":
                    with ZipFile(path,"w") as z:z.writestr("AndroidManifest.xml",b"synthetic structure");z.writestr("classes.dex",b"synthetic structure")
                else:path.write_bytes(b"synthetic release component")
                components[lane]={"name":name,"version":"0.1.0-dev.1","source_commit":"a"*40}
            now=int(time());stamp=lambda v:format_timestamp(datetime.fromtimestamp(v,timezone.utc))
            evidence=compatibility_evidence(root,components,["synthetic independent client structural tests"])
            raw=build_release(root,release_id=new_id(),sequence=1,channel="development-test",approval_id=new_id(),created_at=stamp(now-1),expires_at=stamp(now+30),host_platform="linux-x86_64-cpython312",public_key=pub,compatibility_sha256=sha256(evidence).hexdigest(),components=components)
            sig=sign_release(raw,SecretValue(private.private_bytes_raw()),profile="test")
            def offer(lane,identity,platform):return verify_native_offer(root,raw,sig,pub,evidence,lane=lane,identity=identity,platform=platform,channel="development-test",host_platform="linux-x86_64-cpython312",clock=lambda:now)
            self.assertFalse(offer("owner-windows","lfc-owner-windows","windows-x64")["install_allowed"])
            metadata_context=dict(lane="owner-windows",identity="lfc-owner-windows",platform="windows-x64",
                channel="development-test",host_platform="linux-x86_64-cpython312",clock=lambda:now,
                installed_version="0.1.0-dev.0",installed_sha256="0"*64)
            self.assertEqual(inspect_native_metadata(raw,sig,pub,evidence,**metadata_context)["status"],"update-available-test-only")
            for bad_sig,bad_evidence in ((bytes([sig[0]^1])+sig[1:],evidence),(sig,b"{}")):
                with self.assertRaises(ReleaseError):
                    inspect_native_metadata(raw,bad_sig,pub,bad_evidence,**metadata_context)
            self.assertTrue(offer("owner-android","lfc.owner.android","android-api26")["requires_os_signature_and_identity_validation"])
            with self.assertRaises(ReleaseError):offer("owner-android","lfc.android","android-api26")
            (root/components["owner-windows"]["name"]).write_bytes(b"tamper")
            with self.assertRaises(ReleaseError):offer("owner-windows","lfc-owner-windows","windows-x64")

    def test_signed_staged_update_and_recovery(self):
        self._signed_staged_update_and_recovery("linux-x86_64-cpython312")

    def test_signed_arm313_update_and_recovery_fixture(self):
        # The fixture exercises the exact signed host scope, not physical ARM execution.
        self._signed_staged_update_and_recovery("linux-armv7-cpython313")

    def _signed_staged_update_and_recovery(self, platform):
        with tempfile.TemporaryDirectory(prefix="lfc-updater-test-") as temp:
            root=Path(temp);updates=root/"served";updates.mkdir(mode=0o700)
            private=Ed25519PrivateKey.generate();key=SecretValue(private.private_bytes_raw());pub=private.public_key().public_bytes_raw()
            channel="development-test";clock=[int(time())]
            def stamp(epoch):return format_timestamp(datetime.fromtimestamp(epoch,timezone.utc))
            def release(seq,*,fail=False,chosen=channel,host=platform,expired=False):
                directory=updates/str(seq);directory.mkdir(mode=0o700)
                version="0.1.0-dev."+str(seq)
                specs={}
                for lane,(_,extension,_) in LANES.items():
                    name=f"{lane}-{version}.{extension}";source=f"{seq:040x}"
                    if lane=="owner-service":
                        code="raise SystemExit(1)\n" if fail else (
                            "from pathlib import Path\nimport json,os,sys,time\np=Path(sys.argv[1]); parent=int(sys.argv[2])\n"
                            "while os.getppid()==parent:\n t=p.with_suffix('.new');t.write_text(json.dumps({'version':"+repr(version)+",'monotonic':time.monotonic()}));t.replace(p);time.sleep(.1)\n")
                        with ZipFile(directory/name,"w") as z:z.writestr(ZipInfo("__main__.py",(1980,1,1,0,0,0)),code)
                    else:(directory/name).write_bytes((lane+" isolated fixture "+version).encode())
                    specs[lane]={"name":name,"version":version,"source_commit":source}
                compatibility=compatibility_evidence(directory,specs,["synthetic signed release fixture; no product acceptance"])
                raw=build_release(directory,release_id=new_id(),sequence=seq,channel=chosen,approval_id=new_id(),created_at=stamp(clock[0]-(100 if expired else 1)),expires_at=stamp(clock[0]-(1 if expired else -300)),host_platform=host,public_key=pub,compatibility_sha256=sha256(compatibility).hexdigest(),components=specs)
                signature=sign_release(raw,key,profile="test")
                (directory/"manifest.json").write_bytes(raw);(directory/"manifest.ed25519").write_bytes(signature);(directory/"compatibility.json").write_bytes(compatibility)
                return directory
            one,two,three,four,five=(release(n,fail=n==3) for n in (1,2,3,4,5))
            wrong_channel=release(6,chosen="bench-fixture-test");wrong_host=release(7,host="linux-armv7-cpython312");expired=release(8,expired=True);tampered=release(9);interrupted=release(10)
            current=[one];cut=[None];requested=[]
            cert,certkey=root/"cert.pem",root/"key.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(certkey),"-out",str(cert),"-days","1","-subj","/CN=lfc-test-updates","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
            certkey.chmod(0o600)
            class Handler(BaseHTTPRequestHandler):
                def log_message(self,*args):pass
                def do_GET(self):
                    requested.append(self.path)
                    m=re.fullmatch(r"/development-test/([A-Za-z0-9_.-]+)",self.path)
                    if m is None:self.send_error(404);return
                    path=current[0]/m.group(1)
                    if not path.is_file():self.send_error(404);return
                    payload=path.read_bytes()
                    self.send_response(200);self.send_header("Content-Length",str(len(payload)));self.end_headers()
                    if cut[0]==path.name:self.wfile.write(payload[:max(1,len(payload)//2)])
                    else:self.wfile.write(payload)
            class Server(HTTPServer):
                def get_request(self):
                    conn,addr=super().get_request();conn.settimeout(3)
                    try:return self.context.wrap_socket(conn,server_side=True),addr
                    except BaseException:conn.close();raise
            config=Config(profile="test")
            with Server(("127.0.0.1",0),Handler) as server:
                server.context=TlsServerPolicy(cert,certkey).context()
                thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                runtime=FixtureRuntime(root/"runtime")
                source=FixedTlsSource(f"https://127.0.0.1:{server.server_port}",channel,TlsClientPolicy(ca_file=cert))
                updater=HostUpdater(config,root/"host",source,pub,channel,platform,runtime,clock=lambda:clock[0])
                try:
                    self.assertEqual(updater.report()["journal_result"],"not-started")
                    self.assertFalse(updater.report()["live_health_verified"])
                    self.assertIsNone(updater.report()["current"])
                    self.assertEqual(requested,[])
                    self.assertEqual(updater.poll_once(),"activated")
                    first=updater.state()["current"];original=runtime.data.read_bytes()
                    before_report=(root/"host"/"state.json").read_bytes()
                    requests_before=len(requested)
                    report=updater.report()
                    self.assertEqual(report["current"]["sequence"],1)
                    self.assertEqual(report["current"]["components"]["owner-android"],"0.1.0-dev.1")
                    self.assertFalse(report["blocked"])
                    self.assertEqual((root/"host"/"state.json").read_bytes(),before_report)
                    self.assertEqual(len(requested),requests_before)
                    self.assertNotIn(first,json.dumps(report))
                    self.assertNotIn(str(root),json.dumps(report))
                    installed=next(r for r in decode_canonical((one/"manifest.json").read_bytes())["artifacts"] if r["id"]=="owner-android")
                    context=dict(lane="owner-android",identity="lfc.owner.android",
                        platform="android-api26",channel=channel,host_platform=platform,
                        installed_version=installed["version"],installed_sha256=installed["sha256"],
                        minimum_sequence=1,clock=lambda:clock[0])
                    def inspect(**overrides):
                        return check_native_metadata(source,pub,**(context|overrides))
                    requested.clear()
                    self.assertEqual(inspect()["status"],"current")
                    self.assertEqual(requested,["/development-test/"+name for name in
                        ("manifest.json","manifest.ed25519","compatibility.json")])
                    current[0]=two
                    requested.clear()
                    offer=inspect()
                    self.assertEqual(offer["status"],"update-available-test-only")
                    self.assertEqual(offer["offered_version"],"0.1.0-dev.2")
                    self.assertFalse(offer["install_allowed"])
                    self.assertFalse(offer["artifact_downloaded"])
                    self.assertEqual(len(requested),3)
                    for invalid in ({"identity":"lfc.android"},{"platform":"windows-x64"},
                                    {"minimum_sequence":3},{"installed_version":"0.1.0-dev.3"},
                                    {"installed_version":"0.1.0-dev.2"},{"channel":"bench-fixture-test"}):
                        with self.assertRaises(ReleaseError):inspect(**invalid)
                    for directory in (wrong_host,wrong_channel,expired):
                        current[0]=directory
                        with self.assertRaises(ReleaseError):inspect()
                    current[0]=one
                    with self.assertRaises(ReleaseError):inspect(installed_sha256="0"*64)
                    self.assertEqual((root/"host"/"state.json").read_bytes(),before_report)
                    self.assertEqual(updater.poll_once(),"current")
                    # Authenticated, scoped, read-only reporting endpoint. A push
                    # proof cannot substitute for the dedicated status proof.
                    org,event=new_id(),new_id()
                    status_proof=SecretValue(b"isolated-read-proof-0123456789abcdef")
                    with TestStatusServer(updater,status_proof,TlsServerPolicy(cert,certkey),org,event,profile="test",clock=lambda:clock[0]) as status_server:
                        reporter=Thread(target=status_server.serve_forever,daemon=True);reporter.start()
                        try:
                            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
                            endpoint=f"https://127.0.0.1:{status_server.server_port}"+status_server.route
                            header={"Authorization":"Bearer "+status_proof.reveal_text()}
                            with opener.open(urllib.request.Request(endpoint,headers=header),timeout=5) as response:
                                envelope=json.load(response)
                                self.assertEqual(response.headers["Cache-Control"],"no-store")
                                self.assertEqual((envelope["org_id"],envelope["event_id"]),(org,event))
                                self.assertEqual(envelope["sampled_at_epoch"],clock[0])
                                self.assertEqual(envelope["update"]["current"]["sequence"],1)
                                self.assertFalse(envelope["update"]["live_health_verified"])
                            for url,headers,method in (
                                (endpoint,{},"GET"),
                                (endpoint,{"Authorization":"Bearer fixture-test-notification"},"GET"),
                                (endpoint.replace(event,new_id()),header,"GET"),
                                (endpoint,header,"POST"),
                            ):
                                with self.assertRaises(urllib.error.HTTPError) as raised:
                                    opener.open(urllib.request.Request(url,headers=headers,method=method),timeout=5)
                                self.assertIn(raised.exception.code,(403,405))
                            with updater.locked():
                                with opener.open(urllib.request.Request(endpoint,headers=header),timeout=5) as response:
                                    self.assertEqual(json.load(response)["update"]["status"],"busy")
                        finally:status_server.shutdown();reporter.join(3)
                    self.assertEqual((root/"host"/"state.json").read_bytes(),before_report)
                    # Actual periodic worker performs a live no-op against the
                    # fixed TLS fixture and exits promptly on cooperative stop.
                    requested.clear()
                    stop=Event();results=[]
                    worker=Thread(target=lambda:results.append(run_periodic_pull(updater,stop,PullPolicy(1,2),profile="test")))
                    worker.start()
                    from time import monotonic,sleep
                    deadline=monotonic()+5
                    while not requested and monotonic()<deadline:sleep(.02)
                    stop.set();worker.join(5)
                    self.assertFalse(worker.is_alive())
                    self.assertTrue(requested)
                    self.assertEqual(results,["stopped"])
                    with updater.locked() as held:
                        self.assertTrue(held);self.assertEqual(updater.poll_once(),"busy")
                        busy=updater.report()
                        self.assertEqual(busy["status"],"busy");self.assertIsNone(busy["current"])
                    self.assertEqual(updater.signal(SecretValue(b"bad"),SecretValue(b"signal")),"signal-denied")
                    current[0]=two
                    signal_key=SecretValue(b"fixture-test-notification")
                    with TestSignalServer(updater,signal_key,TlsServerPolicy(cert,certkey),profile="test") as push:
                        pt=Thread(target=push.serve_forever,daemon=True);pt.start()
                        try:
                            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
                            endpoint=f"https://127.0.0.1:{push.server_port}/update-check"
                            with opener.open(urllib.request.Request(endpoint,data=b"",headers={"Authorization":"Bearer fixture-test-notification"},method="POST"),timeout=12) as response:
                                self.assertEqual(json.load(response)["status"],"activated")
                        finally:push.shutdown();pt.join(3)
                    second=updater.state()["current"];self.assertNotEqual(first,second)
                    current[0]=three;self.assertEqual(updater.poll_once(),"rollback-verified");self.assertEqual(updater.state()["current"],second)
                    report=updater.report()
                    self.assertEqual(report["current"]["sequence"],2)
                    self.assertEqual(report["highwater"],3)
                    self.assertEqual(report["journal_result"],"rollback-verified")
                    self.assertIsNone(report["pending"])
                    self.assertEqual(updater.poll_once(),"replay-denied")
                    current[0]=one;self.assertEqual(updater.poll_once(),"replay-denied")
                    for directory in (wrong_channel,wrong_host,expired):
                        current[0]=directory;self.assertEqual(updater.poll_once(),"preflight-denied")
                    current[0]=tampered;path=next(tampered.glob("staff-service*.pyz"));original_bytes=path.read_bytes()
                    path.write_bytes(b"x"*len(original_bytes));self.assertEqual(updater.poll_once(),"preflight-denied");path.write_bytes(original_bytes)
                    proof=tampered/"compatibility.json";evidence=proof.read_bytes();proof.write_bytes(b"{}");self.assertEqual(updater.poll_once(),"preflight-denied");proof.write_bytes(evidence)
                    signature=tampered/"manifest.ed25519";signed=signature.read_bytes();signature.write_bytes(bytes([signed[0]^1])+signed[1:]);self.assertEqual(updater.poll_once(),"preflight-denied");signature.write_bytes(signed)
                    current[0]=interrupted;cut[0]=next(interrupted.glob("staff-service*.pyz")).name
                    self.assertEqual(updater.poll_once(),"preflight-denied");cut[0]=None
                    self.assertEqual(updater.state()["current"],second)
                    # Simulated process interruption after real new worker activation, journal survives.
                    current[0]=four;activate=runtime.activate
                    def crash(path):activate(path);raise Crash()
                    runtime.activate=crash
                    with self.assertRaises(Crash):updater.poll_once()
                    self.assertIsNotNone(updater.state()["pending"])
                    report=updater.report()
                    self.assertEqual(report["current"]["sequence"],2)
                    self.assertEqual(report["pending"]["sequence"],4)
                    self.assertEqual(report["journal_result"],"activating")
                    self.assertNotIn(updater.state()["pending"]["continuity"],json.dumps(report))
                    runtime.activate=activate
                    new_updater=HostUpdater(config,root/"host",source,pub,channel,platform,runtime,clock=lambda:clock[0])
                    self.assertEqual(new_updater.poll_once(),"rollback-verified");self.assertEqual(new_updater.state()["current"],second)
                    self.assertEqual(new_updater.poll_once(),"replay-denied");self.assertEqual(runtime.data.read_bytes(),original)
                    # Failed data continuity must block, not overwrite newer synthetic state.
                    current[0]=five
                    def changed(path):
                        activate(path)
                        if path.name.startswith("r-0000000005"):
                            runtime.data.write_bytes(b"new synthetic state");raise ReleaseError("test interrupted continuity")
                    runtime.activate=changed
                    self.assertEqual(new_updater.poll_once(),"manual-recovery-required")
                    self.assertEqual(runtime.data.read_bytes(),b"new synthetic state")
                    self.assertEqual(new_updater.poll_once(),"manual-recovery-required")
                    self.assertTrue(new_updater.state()["blocked"])
                    self.assertEqual(run_periodic_pull(new_updater,Event(),PullPolicy(1,2),profile="test"),"manual-recovery-required")
                    self.assertTrue(new_updater.report()["blocked"])
                    state_file=root/"host"/"state.json"
                    original_state=state_file.read_bytes()
                    state=decode_canonical(original_state)
                    state["last_result"]="SYNTHETIC-PRIVATE-SENTINEL"
                    state_file.write_bytes(encode_canonical(state))
                    report=new_updater.report()
                    self.assertEqual(report["status"],"unavailable")
                    self.assertNotIn("SYNTHETIC-PRIVATE-SENTINEL",json.dumps(report))
                    self.assertIsNone(report["blocked"])
                    state_file.write_bytes(original_state)
                    known_good=root/"host"/"releases"/state["current"]/"manifest.ed25519"
                    signed=known_good.read_bytes()
                    known_good.write_bytes(bytes([signed[0]^1])+signed[1:])
                    self.assertEqual(new_updater.report()["status"],"unavailable")
                    known_good.write_bytes(signed)
                    self.assertEqual(new_updater.report()["status"],"available")
                finally:runtime.stop();server.shutdown();thread.join(3)


if __name__=="__main__":unittest.main()
