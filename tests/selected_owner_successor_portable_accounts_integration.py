"""Actual ordinary native portable recovery on journal-selected recovered v3 (TEST only)."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import Popen,PIPE,run,check_output
from unittest.mock import patch
from time import monotonic,sleep
from http.client import HTTPSConnection
from urllib.parse import urlsplit
import json,os,select,sys,ssl,shlex

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from selected_credentials_integration import run as scenario,paths,HANDLE,SEED
from recovery_watcher_integration import witness
from recovery_profile_export_integration import export
from recovery_owner_successor_activation_integration import after
from selected_browser_recovery_integration import after as browser_recovery
from native_bench.selected_recovery_credentials import sealed_recovery_credentials,open_recovery_credentials
from bench_update.supervisor import BenchSupervisor
from bench_update.recovery_generation_validation import verify_committed
from bench_update.persistent_runtime import private_read
from stable_test_signing_supervisor_integration import HOST
from lfc_foundation.ecosystem.engine import TestHostRuntime
from lfc_foundation.values import encode_canonical

WINDOWS_WITNESS_COMMIT="5f66275d559ece6ab1181cd273de130e237f5287"
WINDOWS_WITNESS_TREE="7e766c634a9522f06687a685103dd0e3fd71cc29"
ANDROID_WITNESS_COMMIT="2b09e5fdf15fbd666f95f529c9696c440855b80b"
ANDROID_WITNESS_TREE="f82f36a6c784d9b0899237c68e9cc3b64d147c89"
ANDROID_SHA="4224c7fc8679c0eeac1812235609f976a9dfd7dd4b30ca87819cd09e51647668"

def private_file(path,value):
    fd=os.open(path,os.O_WRONLY|os.O_EXCL|os.O_CREAT,0o600)
    with os.fdopen(fd,"wb") as output:output.write(encode_canonical(value))
    return path

def advance_probe(args,now,otp,passed):
    with Popen(args,stdin=PIPE,stdout=PIPE,stderr=PIPE,text=True,bufsize=1) as proc:
        try:
            deadline=monotonic()+100;result=False
            while monotonic()<deadline:
                if not select.select([proc.stdout],[],[],2)[0]:
                    if proc.poll() is not None:break
                    continue
                line=proc.stdout.readline().strip()
                if line=="ADVANCE":
                    now[0]+=30;proc.stdin.write(f"{now[0]} {otp(SEED,now[0]//30)}\n");proc.stdin.flush()
                elif line==passed:result=True;break
                elif not line and proc.poll() is not None:break
                else:raise AssertionError("Unexpected synthetic portable recovery probe outcome")
            assert proc.wait(timeout=10)==0 and result
        finally:
            if proc.poll() is None:proc.terminate();proc.wait(timeout=10)

def child(fd,release,epoch,witness_path,windows,jar,classes):
    pp=paths(release);stores=open_recovery_credentials(fd,release,pp)
    sys.path[:0]=[str(p) for p in pp.values()]
    from staff_system.identity.local_mfa import otp
    from native_bench.selected_account_providers import build_selected_accounts
    from native_bench.local_attendee_gateway import PREFIX as ATTENDEE
    from native_bench.local_staff_gateway import PREFIXES as STAFF
    old=json.loads(witness_path.read_bytes());now=[epoch];clock=lambda:now[0]
    assert sha256(jar.read_bytes()).hexdigest()==ANDROID_SHA
    spw="Synthetic browser recovered Staff 107!";win_next="Synthetic selected Windows recovered 108!"
    staff_next="Synthetic selected Android Staff recovered 109!"
    apw="Synthetic browser recovered attendee 106!";attendee_next="Synthetic selected Android attendee recovered 110!"
    with TemporaryDirectory(prefix="lfc-selected-portable-accounts-") as td:
        root=Path(td)
        with build_selected_accounts(root,stores,("127.0.0.1",("127.0.0.1",),900,True),clock=clock,
                                     recovery_artifacts={n:pp[n] for n in ("staff","reg")}) as state:
            g=state["gateway"];origin=urlsplit(g.origin)
            context=ssl.create_default_context(cafile=str(g.certificate.with_suffix(".pem")))
            def request(prefix,command,body,token=None):
                conn=HTTPSConnection(origin.hostname,origin.port,context=context,timeout=10)
                headers={"Content-Type":"application/json"}
                if token is not None:headers["Authorization"]="Bearer "+token
                try:
                    conn.request("POST",prefix+command,body=encode_canonical(body),headers=headers)
                    response=conn.getresponse();value=json.loads(response.read())
                    return response.status,value
                finally:conn.close()
            def call(prefix,command,body,token=None,status=200):
                code,value=request(prefix,command,body,token)
                assert code==status,(command,code,status)
                return value
            # Verify registration profile and badge before changing any synthetic
            # credentials; use separate owning account sessions afterward.
            original=call(ATTENDEE,"login",{"handle":HANDLE,"password":apw});token=original["access_token"]
            assert original["actor_id"]==old["attendee"]
            badge_args={"order_id":old["order"],"hold_id":old["hold"],"slot":1}
            badge=call(ATTENDEE,"registration/badge-issue",badge_args,token)["credential"]
            base={"origin":g.origin,"fingerprint":g.fingerprint,"pin":g.fingerprint,"certificate":str(g.certificate),"handle":HANDLE}
            config=private_file(root/"windows.json",{**base,"old_password":spw,"new_password":win_next,"actor_id":old["staff"]})
            advance_probe([str(windows),str(config),"selected"],now,otp,"PASS")
            print("PASS: actual selected Windows Staff portable recovery with same actor and fresh MFA",flush=True)
            config=private_file(root/"android-staff.json",{**base,"old_password":win_next,"new_password":staff_next})
            classpath=os.pathsep.join((str(jar),str(classes)))
            advance_probe(["java","-cp",classpath,"lfc.android.api.LocalStaffRecoveryProbe",str(config),"selected"],now,otp,"PORTABLE_STAFF_RECOVERY_PASSED")
            print("PASS: actual selected Android Staff portable recovery, existing role and fresh MFA",flush=True)
            config=private_file(root/"android-attendee.json",{**base,"old_password":apw,"new_password":attendee_next,
                                                               "attendee_id":old["profile"],"actor_id":old["attendee"],"epoch":now[0]})
            run(["java","-cp",classpath,"lfc.android.api.LocalRecoveryProbe",str(config),"selected"],check=True,timeout=120)
            call(ATTENDEE,"account",{},token,status=403)
            current=call(ATTENDEE,"login",{"handle":HANDLE,"password":attendee_next});token=current["access_token"]
            assert current["actor_id"]==old["attendee"] and current["badge_key"]==old["badge"]
            assert call(ATTENDEE,"registration/profile-current",{},token)["profile"]["attendee_id"]==old["profile"]
            assert call(ATTENDEE,"registration/receipt",{"order_id":old["order"]},token)["receipt_available"]
            assert call(ATTENDEE,"registration/badge-issue",badge_args,token)["credential"]==badge
            for client in ("windows-staff","android-staff"):
                now[0]+=30
                body=lambda:{"handle":HANDLE,"password":staff_next,"otp":otp(SEED,now[0]//30)}
                code,staff=request(STAFF[client],"login",body())
                if code==429:
                    assert staff=={"code":"RATE_LIMIT"}
                    print("TEST gateway rate budget reached; waiting full real window for fresh proof.",flush=True)
                    sleep(61);now[0]+=90
                    code,staff=request(STAFF[client],"login",body())
                assert code==200,(client,code)
                assert staff["actor_id"]==old["staff"] and staff["role"]=="volunteer"
                assert call(STAFF[client],"account",{},staff["access_token"])["handle"]==HANDLE
            print("PASS: actual selected v3 portable Windows Staff and Android Staff/attendee recovery on same owning identities, profile, receipt and badge continuity",flush=True)

def portable(s,epoch,active,eid,windows,jar,classes):
    proof=verify_committed(s.host,s.cache.root,s.cache.key,HOST,active,s.evidence,eid)
    watched=[s.host/"state.json",s.host/"host-binding.json",s.root/"profile-recovery.json"]
    watched += [proof["source_generation"]/n/(n+".sqlite3") for n in ("staff","reg","website")]
    before={p:sha256(p.read_bytes()).hexdigest() for p in watched}
    binding=sha256(private_read(s.host,"host-binding.json",4096)).hexdigest()
    supervisor=BenchSupervisor(s.cache,b"",None,s.host,TestHostRuntime(),None,None)
    with supervisor.session_release(inherit_lock=True) as (release,lease):
        assert release==active
        with sealed_recovery_credentials(s.host,s.cache.root,s.cache.key,HOST,binding,release,s.evidence,eid,lease) as fd:
            run([sys.executable,str(Path(__file__).resolve()),"child",str(fd),str(release),str(epoch+1200),
                 str(s.root.parent/"native-only-test-ids.json"),str(windows),str(jar),str(classes)],
                pass_fds=(fd,lease),check=True,timeout=330)
    assert before=={p:sha256(p.read_bytes()).hexdigest() for p in watched}

def build_probes(windows_repo,android_repo,jar,output):
    # Exact reviewed test-source commits; independent runtime pins are still the
    # original artifact source and not these evidence-only commits.
    for repo,commit,tree in ((windows_repo,WINDOWS_WITNESS_COMMIT,WINDOWS_WITNESS_TREE),
                             (android_repo,ANDROID_WITNESS_COMMIT,ANDROID_WITNESS_TREE)):
        assert check_output(["git","-C",str(repo),"rev-parse","HEAD"],text=True).strip()==commit
        assert check_output(["git","-C",str(repo),"rev-parse","HEAD^{tree}"],text=True).strip()==tree
        assert not check_output(["git","-C",str(repo),"status","--porcelain"],text=True).strip()
    assert sha256(jar.read_bytes()).hexdigest()==ANDROID_SHA
    windows=output/"windows-staff-recovery";classes=output/"java";classes.mkdir()
    names=["tests/local_staff_recovery_probe.cpp","src/account/local_staff.cpp","src/account/session.cpp","src/account/tls.cpp",
           "src/api/json.cpp","src/bench/bench_routes.cpp","src/bench/bench_profile.cpp"]
    flags=shlex.split(check_output(["pkg-config","--cflags","--libs","libcurl","openssl"],text=True))
    run(["g++","-std=c++20","-Wall","-Wextra","-Werror","-O2",*names,*flags,"-o",str(windows)],cwd=windows_repo,check=True,timeout=120)
    run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-Xlint:all","-Werror","-cp",str(jar),"-d",str(classes),
         str(android_repo/"tests/LocalRecoveryProbe.java"),str(android_repo/"tests/LocalStaffRecoveryProbe.java")],check=True,timeout=60)
    return windows,classes


if __name__=="__main__":
    if sys.argv[1]=="child":
        child(int(sys.argv[2]),Path(sys.argv[3]),int(sys.argv[4]),*(Path(p).resolve() for p in sys.argv[5:]))
    else:
        source,anchor,current,target,successor,windows_repo,android_repo,jar=map(lambda p:Path(p).resolve(),sys.argv[1:])
        with TemporaryDirectory(prefix="lfc-selected-native-build-") as work:
            windows,classes=build_probes(windows_repo,android_repo,jar,Path(work))
            def after_selected(s,epoch,active,eid):
                browser_recovery(s,epoch,active,eid)
                portable(s,epoch,active,eid,windows,jar,classes)
            import selected_browser_recovery_integration as browser
            with patch.object(browser,"after",side_effect=after_selected):
                scenario(source,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
                     post_reopen=lambda s,epoch:witness(s,epoch,target,via_cache=True,via_profile_delivery=True,before_activate=export,
                       after=lambda s,epoch,selected,eid:after(s,epoch,selected,eid,successor)))
