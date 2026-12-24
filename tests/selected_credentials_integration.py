"""Local signed TEST selected-generation account witness (no physical or CI IO)."""
from contextlib import contextmanager, ExitStack
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from time import time
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import json
import os
import ssl
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"src"), str(ROOT/"scripts"), str(ROOT/"tests")]

from credential_generation_activation_integration import CredentialScenario
from generation_activation_integration import files, manifest_at
from provision_test_signing import provision_test_signing
from ecosystem_release import assemble, verify
from bench_update.cache import CHANNEL
from bench_update.ci_evidence import prepare, sign, digest
from bench_update.reviewed_adapter import LANES
from connected_bench_supervisor import watcher_lock
from lfc_foundation.ecosystem.manifest import ReleaseError, parse_release
from lfc_foundation.values import encode_canonical
from native_bench.selected_credentials import sealed_selected_credentials, open_selected_credentials
from stable_test_signing_supervisor_integration import HOST
from test_ci_gate import Reader, POLICY

HANDLE = "test-selected-witness"
PASSWORD = "Synthetic only test credential 71!"
NEW = "Synthetic only rotated credential 82!"
SEED = bytes(range(32))  # public deterministic test vector, never real MFA


def paths(release):
    data = parse_release((release/"manifest.json").read_bytes())
    rows = {row["id"]: row["name"] for row in data["artifacts"]}
    return {name: release/rows[lane] for name, lane in LANES.items()}


@contextmanager
def serving(server, cert, prefix):
    with server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        ssl_context = ssl.create_default_context(cafile=str(cert))
        def call(cmd, body, status, token=None):
            headers = {"Content-Type": "application/json"}
            if token:
                headers["Authorization"] = "Bearer "+token
            req = Request(f"https://127.0.0.1:{server.server_port}/{prefix}/v1/{cmd}",
                          data=encode_canonical(body), headers=headers)
            try:
                with urlopen(req, timeout=10, context=ssl_context) as res:
                    assert res.status == status, (prefix, cmd, res.status)
                    return json.load(res)
            except HTTPError as err:
                assert err.code == status, (prefix, cmd, err.code, status)
                return json.load(err)
        try:
            yield call
        finally:
            server.shutdown()
            thread.join(3)


def child(fd, release, phase, epoch, cert, key):
    providers = paths(release)
    stores = open_selected_credentials(fd, release, providers)
    sys.path[:0] = [str(p) for p in providers.values()]
    from lfc_foundation.security import SecretValue, TlsServerPolicy, TlsClientPolicy
    from lfc_foundation.values import new_id
    from staff_system.domain import EventScope
    from staff_system.identity.local_mfa import otp
    from staff_system.identity.local_server import LocalCredentialServer as StaffServer, LocalCredentialProvider as StaffProvider
    from reg_system.identity.local_server import LocalCredentialServer as RegServer, LocalCredentialProvider as RegProvider
    from native_bench.local_staff_providers import StaffTraining
    clock = lambda: epoch
    def code():
        return otp(SEED, clock()//30)
    tls = TlsServerPolicy(cert, key)
    from native_bench.selected_training import prepare_staff_scope,prepare_reg_scope,read_training_scope,PLAN
    from native_bench.selected_reference import start_reference
    if phase == "create":
        denied(lambda:read_training_scope(stores,clock=clock))
        denied(lambda:prepare_staff_scope(stores,confirm_test=False,clock=clock))
        plan=prepare_staff_scope(stores,confirm_test=True,clock=clock)
        # Simulate restart after the Staff part: normal reopen refuses to seed Reg.
        denied(lambda:read_training_scope(stores,clock=clock))
        with ExitStack() as cleanup:
            def serve(server):
                cleanup.enter_context(server)
                thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                def stop():server.shutdown();thread.join(3)
                cleanup.callback(stop)
                return f"https://127.0.0.1:{server.server_port}"
            ref=start_reference(stores,plan,tls,TlsClientPolicy(ca_file=cert),serve,clock=clock)
            assert prepare_reg_scope(stores,ref,confirm_test=True,clock=clock)==plan
            assert prepare_reg_scope(stores,ref,confirm_test=True,clock=clock)==plan
        assert prepare_staff_scope(stores,confirm_test=True,clock=clock)==plan
        assert read_training_scope(stores,clock=clock)==plan
        # Tampered plan is never healed or replaced by normal reopen.
        path=stores.staff.parent/PLAN
        raw=path.read_bytes()
        altered=json.loads(raw);altered["plan"]["org"]=new_id()
        path.write_bytes(encode_canonical(altered))
        denied(lambda:read_training_scope(stores,clock=clock))
        path.write_bytes(raw)
        assert read_training_scope(stores,clock=clock)==plan
        scope=EventScope(plan["org"],plan["event"])
        StaffTraining(stores.staff, scope, stores.staff_wrap_key, clock).enroll(
            HANDLE, SecretValue(PASSWORD.encode()), SecretValue(SEED), SecretValue(code().encode()), "volunteer")
    else:
        plan=read_training_scope(stores,clock=clock)
    print("PASS: exact persistent synthetic training scope",phase,flush=True)
    with serving(RegServer(RegProvider(stores.reg, profile="test", clock=clock), tls, profile="test"), cert, "local-attendee") as reg:
        client = "android-attendee"
        if phase == "create":
            reg("create", {"handle": HANDLE, "password": PASSWORD}, 201)
        if phase == "rotate":
            grant = reg("login", {"handle": HANDLE, "password": PASSWORD, "client": client}, 200)["access_token"]
            reg("account", {"client": "website-attendee"}, 403, grant)
            assert reg("account", {"client": client}, 200, grant)["handle"] == HANDLE
            reg("change-password", {"client": client, "current_password": PASSWORD, "new_password": NEW}, 200, grant)
            reg("account", {"client": client}, 403, grant)
        elif phase == "reopen":
            grant = reg("login", {"handle": HANDLE, "password": NEW, "client": client}, 200)["access_token"]
            assert reg("account", {"client": client}, 200, grant)["handle"] == HANDLE
            reg("logout", {"client": client}, 200, grant)
            reg("account", {"client": client}, 403, grant)
    with serving(StaffServer(StaffProvider(stores.staff, stores.staff_wrap_key, profile="test", clock=clock), tls, profile="test"), cert, "local-staff") as staff:
        if phase == "create":
            staff("login", {"handle": HANDLE, "password": PASSWORD, "otp": code(), "client": "windows-staff"}, 403)
        elif phase == "rotate":
            client = "windows-staff"
            grant = staff("login", {"handle": HANDLE, "password": PASSWORD, "otp": code(), "client": client}, 200)["access_token"]
            assert staff("account", {"client": client}, 200, grant)["handle"] == HANDLE
            staff("account", {"client": "android-staff"}, 403, grant)
            # Logout proves the original enrollment survives a fresh process.
            staff("logout", {"client": client}, 200, grant)
            staff("account", {"client": client}, 403, grant)
        elif phase == "reopen":
            client = "android-staff"
            grant = staff("login", {"handle": HANDLE, "password": PASSWORD, "otp": code(), "client": client}, 200)["access_token"]
            assert staff("account", {"client": client}, 200, grant)["handle"] == HANDLE
            staff("logout", {"client": client}, 200, grant)
            staff("account", {"client": client}, 403, grant)
    print("PASS: owning loopback credential providers", phase, flush=True)


def denied(operation):
    try:
        operation()
    except (ValueError, OSError, ReleaseError):
        return
    raise AssertionError("Invalid selected credential context accepted")


def run(old_recipe, anchor_recipe, current_recipe, *, child_script=None, step=30, operator_probe=False,onsite_browser_probe=False,private_browser_probe=False,role_probe=False,tiles_probe=False,interim_recipe=None,post_reopen=None):
    with TemporaryDirectory(prefix="lfc-selected-credential-", dir="/tmp") as td:
        root = Path(td)
        private = root/"keys"
        pins = provision_test_signing(private, confirm_test_only=True)
        public, p256 = private/"release-ed25519.pub", private/"native-p256.pub"
        ed_key = private/"release-ed25519.seed"
        opts = {"test_ed25519_key": ed_key, "test_ed25519_public_sha256": pins["ed25519_public_sha256"],
                "test_p256_key": private/"native-p256.scalar", "test_p256_public_sha256": pins["p256_public_sha256"]}
        first,anchor=(root/"sequence1",root/"sequence2")
        interim=root/"sequence3" if interim_recipe is not None else None
        sequence=4 if interim is not None else 3
        current=root/f"sequence{sequence}"
        recipes=[old_recipe,anchor_recipe]+([interim_recipe] if interim is not None else [])+[current_recipe]
        directories=[first,anchor]+([interim] if interim is not None else [])+[current]
        for seq,recipe,directory in zip(range(1,sequence+1),recipes,directories):
            assemble(recipe, directory, CHANNEL, HOST, seq, **opts)
            verify(directory, public, CHANNEL, HOST, require_native_receipts=True, p256_key=p256, require_p256=True)
        policy = encode_canonical(POLICY)
        def approved(directory):
            manifest = manifest_at(directory)
            review, signed = root/("review-"+directory.name), root/("signed-"+directory.name)
            common = (directory, HOST, public.read_bytes(), pins["ed25519_public_sha256"], policy, digest(policy), manifest, manifest, True)
            evidence = prepare(*common, [{"workflow_id":42, "run_id":200, "attempt":1}], Reader(), review)
            sign(*common, review, digest(evidence), ed_key, Reader(), signed)
            return {**files(directory), **files(signed)}
        anchor_payload, current_payload = approved(anchor), approved(current)
        interim_payload=approved(interim) if interim is not None else None
        cert, key = root/"cert.pem", root/"key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-keyout", str(key),
                        "-out", str(cert), "-days", "1", "-subj", "/CN=synthetic-selected",
                        "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:TRUE"],
                       check=True, capture_output=True, timeout=20)
        key.chmod(0o600)
        s = CredentialScenario(root/"host", first, anchor, public, cert, key, anchor_payload)
        binding = sha256((s.host/"host-binding.json").read_bytes()).hexdigest()
        epoch = int(time())
        def session(supervisor, phase, offset):
            with supervisor.session_release(inherit_lock=True) as (release, lease):
                args = (s.host, s.cache.root, s.cache.key, HOST, binding, release, s.evidence, lease)
                def wrong(index, value):
                    altered = list(args)
                    altered[index] = value
                    with sealed_selected_credentials(*altered):
                        pass
                denied(lambda: wrong(6, "0"*64))
                denied(lambda: wrong(5, first))
                denied(lambda: wrong(7, -1))
                with sealed_selected_credentials(*args) as fd:
                    incorrect = paths(release)
                    incorrect["reg"] = paths(first)["reg"]
                    denied(lambda: open_selected_credentials(os.dup(fd), release, incorrect))
                    child_args = [sys.executable, str(child_script or Path(__file__).resolve()), "child", str(fd), str(release),
                                  phase, str(epoch+offset), str(cert), str(key)]
                    result = subprocess.run(child_args, pass_fds=(fd, lease), capture_output=True, text=True, timeout=45)
                    if result.returncode:
                        raise AssertionError(result.stderr)
                    print(result.stdout, end="", flush=True)
                assert supervisor.tick()[0] == "session-active"
            s.assert_original()
        with watcher_lock(s.host):
            runtime, supervisor = s.build(s.evidence)
            try:
                assert supervisor.tick()[0] == "activated"
                session(supervisor, "create", 0)
                session(supervisor, "rotate", step)
                if interim_payload is not None:
                    s.source.files=interim_payload
                    outcome,report=supervisor.tick()
                    assert outcome=="activated" and report["current"]["sequence"]==3,(outcome,report)
                    s.assert_original()
                s.source.files = current_payload
                outcome, report = supervisor.tick()
                assert outcome == "activated" and report["current"]["sequence"] == sequence, (outcome, report)
            finally:
                runtime.stop()
        with watcher_lock(s.host):
            runtime, supervisor = s.build(s.evidence)
            try:
                assert supervisor.tick()[0] == "current"
                session(supervisor, "reopen", step*2)
            finally:
                runtime.stop()
        s.assert_original()
        if post_reopen is not None:
            post_reopen(s,epoch)
            s.assert_original()
        if operator_probe:
            # Actual supervisor and account_bench terminal subprocess boundary:
            # local loopback only, no LAN address or extra account creation.
            from select import select
            from time import monotonic
            output=s.root/"selected-operator-trust"
            command=[sys.executable,str(ROOT/"scripts/connected_bench_supervisor.py"),
                "--cache",str(s.cache.root),"--host-root",str(s.host),
                "--trusted-key",str(s.public),"--trusted-key-sha256",digest(s.public.read_bytes()),
                "--host-platform",HOST,"session","--selected-credential-evidence-sha256",s.evidence,
                "--bind","127.0.0.1","--client","127.0.0.1","--output",str(output),"--lifetime","60"]
            if onsite_browser_probe:command.append("--onsite-browser")
            if private_browser_probe:command.append("--private-browser")
            master,slave=os.openpty()
            proc=subprocess.Popen(command,stdin=slave,stdout=slave,stderr=slave,close_fds=True)
            os.close(slave)
            buffer=b""
            try:
                deadline=monotonic()+60
                while b"1 Status | 8 Enroll persistent Staff TEST account" not in buffer and monotonic()<deadline:
                    if select([master],[],[],.5)[0]:
                        try:buffer+=os.read(master,8192)
                        except OSError:break
                    if proc.poll() is not None:break
                assert b"1 Status | 8 Enroll persistent Staff TEST account" in buffer,buffer.decode(errors="replace")
                if role_probe:
                    import re
                    def read_until(marker):
                        data=b"";limit=monotonic()+30
                        while marker not in data and monotonic()<limit:
                            if select([master],[],[],.5)[0]:
                                try:data+=os.read(master,8192)
                                except OSError:break
                            if proc.poll() is not None:break
                        assert marker in data,data.decode(errors="replace")
                        return data.decode(errors="replace")
                    os.write(master,b"9\n")
                    roster=read_until(b"Choose an account number")
                    selected=re.search(r"(\d+)  test-second-staff",roster)
                    assert selected is not None,roster
                    os.write(master,(selected.group(1)+"\n").encode())
                    choices=read_until(b"Choose an ordinary role")
                    target=re.search(r"(\d+)  registration-desk",choices)
                    assert target is not None,choices
                    os.write(master,(target.group(1)+"\n").encode())
                    preview=read_until(b"Type CHANGE ROLE")
                    assert "test-second-staff: volunteer -> registration-desk" in preview
                    os.write(master,b"CHANGE ROLE\n")
                    result=read_until(b"Updated test-second-staff to registration-desk.")
                    assert "Updated test-second-staff" in result
                    os.write(master,b"4\n")
                    database=read_until(b'"live_service_health_checked": false')
                    assert '"read_only": true' in database and "LFC-Registration" not in database
                    assert "LFC-Reg-System" in database
                os.write(master,b"0\n")
                assert proc.wait(timeout=15)==0
                info=json.loads((output/"connection.json").read_text())
                assert info["origin"].startswith("https://127.0.0.1:")
                assert sha256((output/"lfc-public-test-ca.der").read_bytes()).hexdigest()==info["certificate_sha256"]
                if onsite_browser_probe or private_browser_probe:
                    prefix="private-browser" if private_browser_probe else "onsite-browser"
                    browser=json.loads((output/(prefix+".json")).read_text())
                    assert browser["origin"].startswith("https://127.0.0.1:") and browser["network_scope"]=="loopback-only"
                    assert browser["origin"]!=info["origin"]
                    assert sha256((output/("lfc-"+prefix+"-ca.der")).read_bytes()).hexdigest()==browser["certificate_sha256"]
            finally:
                if proc.poll() is None:proc.terminate();proc.wait(timeout=10)
                os.close(master)
            if role_probe:
                import sqlite3
                from contextlib import closing
                db_path=s.generation/"staff"/"staff.sqlite3"
                with closing(sqlite3.connect(db_path.as_uri()+"?mode=ro",uri=True)) as db:
                    assert db.execute("SELECT m.role FROM staff_local_credentials c JOIN staff_memberships m ON c.invite_id=m.id WHERE c.handle=?",
                        ("test-second-staff",)).fetchone()==("registration-desk",)
                print("PASS: actual selected local role menu preview, confirmation and owning commit",flush=True)
            s.assert_original()
            print("PASS: actual supervisor selected-context terminal, trust export and stop",flush=True)
            if tiles_probe:
                from http.client import HTTPConnection
                from urllib.parse import urlencode,urlsplit
                import re
                tiles_output=s.root/"selected-tiles-trust"
                tile_cmd=list(command);tile_cmd[tile_cmd.index("--output")+1]=str(tiles_output)
                tile_cmd.append("--selected-tiles")
                master,slave=os.openpty()
                proc=subprocess.Popen(tile_cmd,stdin=slave,stdout=slave,stderr=slave,close_fds=True)
                os.close(slave);buffer=b""
                try:
                    limit=monotonic()+60;match=None
                    while monotonic()<limit:
                        if select([master],[],[],.5)[0]:
                            try:buffer+=os.read(master,8192)
                            except OSError:break
                        match=re.search(rb"Onsite selected TEST session status tiles: (http://127\.0\.0\.1:\d+)\r?\nOne-use local operator access code: ([A-Za-z0-9_-]+)\r?\n",buffer)
                        if match or proc.poll() is not None:break
                    assert match is not None,"Selected tiles did not launch"
                    origin,code=(x.decode("ascii") for x in match.groups())
                    endpoint=urlsplit(origin)
                    def req(path,fields=None,cookie=None,status=200,wrong_origin=False):
                        h={}
                        if cookie:h["Cookie"]=cookie
                        if fields is not None:
                            h["Origin"]="http://synthetic.invalid" if wrong_origin else origin
                            h["Content-Type"]="application/x-www-form-urlencoded"
                        conn=HTTPConnection(endpoint.hostname,endpoint.port,timeout=5)
                        try:
                            conn.request("GET" if fields is None else "POST",path,urlencode(fields) if fields is not None else None,h)
                            res=conn.getresponse();body=res.read().decode()
                            assert res.status==status,(path,res.status,status)
                            return body,dict(res.headers)
                        finally:conn.close()
                    req("/stores",status=403)
                    req("/signin",{"code":code},status=403,wrong_origin=True)
                    _,headers=req("/signin",{"code":code},status=303)
                    cookie=headers["Set-Cookie"].split(";",1)[0]
                    html,_=req("/",cookie=cookie)
                    native=json.loads((tiles_output/"connection.json").read_text())
                    assert native["origin"] in html and native["certificate_sha256"] in html
                    if onsite_browser_probe or private_browser_probe:
                        prefix="private-browser" if private_browser_probe else "onsite-browser"
                        website=json.loads((tiles_output/(prefix+".json")).read_text())
                        assert website["origin"] in html and website["certificate_sha256"] in html
                    stores,_=req("/stores",cookie=cookie)
                    assert "LFC-Staff-System" in stores and "LFC-Reg-System" in stores and "LFC-Website" in stores
                    assert "confirmed free orders" in stores and "test-second-staff" not in stores
                    csrf=re.search(r"name='csrf' value='([^']+)'",stores).group(1)
                    req("/action",{"action":"stop","csrf":"invalid"},cookie,status=403)
                    req("/action",{"action":"stop","csrf":csrf},cookie)
                    assert proc.wait(timeout=15)==0
                finally:
                    if proc.poll() is None:proc.terminate();proc.wait(timeout=10)
                    os.close(master)
                s.assert_original()
                print("PASS: actual selected account GUI session status, one-use code, CSRF denial, trust and clean stop",flush=True)
        print("PASS: committed generation only, lease exclusion, wrong evidence/release/provider denial, linked successor and restart retain owning credentials", flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "child":
        child(int(sys.argv[2]), Path(sys.argv[3]), sys.argv[4], int(sys.argv[5]), Path(sys.argv[6]), Path(sys.argv[7]))
    else:
        run(*(Path(x).resolve() for x in sys.argv[1:]))
