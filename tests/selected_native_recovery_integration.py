"""Actual signed selected v3 native recovery and supervisor terminal entry point."""
from pathlib import Path
from tempfile import TemporaryDirectory
from hashlib import sha256
from http.client import HTTPSConnection
from urllib.parse import urlsplit
from select import select
from time import monotonic
import json,os,subprocess,sys

ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from selected_credentials_integration import run,paths,denied,HANDLE,NEW,SEED
from recovery_watcher_integration import witness
from native_bench.selected_recovery_credentials import sealed_recovery_credentials,open_recovery_credentials
from bench_update.supervisor import BenchSupervisor
from bench_update.persistent_runtime import private_read
from stable_test_signing_supervisor_integration import HOST
from lfc_foundation.ecosystem.engine import TestHostRuntime
from lfc_foundation.values import encode_canonical

def child(fd,release,epoch,witness_path):
    pp=paths(release);stores=open_recovery_credentials(fd,release,pp)
    sys.path[:0]=[str(p) for p in pp.values()]
    from lfc_foundation.security import TlsClientPolicy
    from staff_system.identity.local_mfa import otp
    from native_bench.selected_account_providers import build_selected_accounts
    from native_bench.local_attendee_gateway import PREFIX as ATTENDEE
    from native_bench.local_attendee_recovery_gateway import PREFIX as ATTENDEE_RECOVERY
    from native_bench.local_staff_gateway import PREFIXES as STAFF
    from native_bench.local_staff_recovery_gateway import PREFIXES as STAFF_RECOVERY
    old=json.loads(witness_path.read_bytes())
    now=[epoch];clock=lambda:now[0]
    def fresh():now[0]+=30;return otp(SEED,now[0]//30)
    artifacts={name:pp[name] for name in ("staff","reg")}
    with TemporaryDirectory(prefix="lfc-selected-v3-recovery-") as tmp:
        work=Path(tmp);binding=("127.0.0.1",("127.0.0.1",),900,True)
        def missing():
            with build_selected_accounts(work,stores,binding,clock=clock):raise AssertionError("Recovery artifacts omitted")
        denied(missing)
        with build_selected_accounts(work,stores,binding,clock=clock,recovery_artifacts=artifacts) as state:
            gateway=state["gateway"];origin=urlsplit(gateway.origin)
            tls=TlsClientPolicy(ca_file=gateway.certificate.with_suffix(".pem")).context()
            def call(path,body=None,token=None,status=200,extra=None):
                headers=dict(extra or {})
                raw=encode_canonical(body) if body is not None else None
                if raw is not None:headers["Content-Type"]="application/json"
                if token is not None:headers["Authorization"]="Bearer "+token
                conn=HTTPSConnection(origin.hostname,origin.port,context=tls,timeout=10)
                try:
                    conn.request("GET" if body is None else "POST",path,body=raw,headers=headers)
                    res=conn.getresponse();data=json.loads(res.read());assert res.status==status,(path,res.status,status)
                    return data
                finally:conn.close()
            def reg(cmd,body=None,token=None,status=200):return call(ATTENDEE+cmd,body,token,status)
            def staff(client,cmd,body=None,token=None,status=200):return call(STAFF[client]+cmd,body,token,status)
            w="windows-staff";a="android-staff";apw="Synthetic native rotated credential 94!"
            npw="Synthetic native recovery rotated 104!";spw="Synthetic Staff recovery rotated 105!"
            assert call(ATTENDEE_RECOVERY+"status")["realm"]=="attendee"
            assert call(STAFF_RECOVERY[w]+"status")["mfa"]=="totp"
            call(ATTENDEE_RECOVERY+"status",extra={"Origin":"https://synthetic.invalid"},status=403)
            login=reg("login",{"handle":HANDLE,"password":apw});at=login["access_token"]
            assert login["actor_id"]==old["attendee"] and login["badge_key"]==old["badge"]==state["badge_public_key"]
            assert reg("registration/receipt",{"order_id":old["order"]},at)["receipt_available"]
            badge_args={"order_id":old["order"],"hold_id":old["hold"],"slot":1}
            badge=reg("registration/badge-issue",badge_args,at)["credential"]
            sw=staff(w,"login",{"handle":HANDLE,"password":NEW,"otp":fresh()});wt=sw["access_token"]
            sa=staff(a,"login",{"handle":HANDLE,"password":NEW,"otp":fresh()});st=sa["access_token"]
            assert sw["actor_id"]==sa["actor_id"]==old["staff"] and sw["role"]==sa["role"]=="volunteer"
            code=call(ATTENDEE_RECOVERY+"issue",{"current_password":apw},at)["recovery_code"]
            body={"handle":HANDLE,"recovery_code":code,"new_password":npw}
            call(ATTENDEE_RECOVERY+"recover",body,at,status=403)
            call(ATTENDEE_RECOVERY+"recover",body)
            reg("account",{},at,status=403)
            call(ATTENDEE_RECOVERY+"recover",body,status=403)
            fresh_a=reg("login",{"handle":HANDLE,"password":npw});at=fresh_a["access_token"]
            assert fresh_a["actor_id"]==old["attendee"] and fresh_a["badge_key"]==old["badge"]
            assert reg("registration/receipt",{"order_id":old["order"]},at)["receipt_available"]
            assert reg("registration/badge-issue",badge_args,at)["credential"]==badge
            assert staff(w,"account",{},wt)["handle"]==HANDLE
            code=call(STAFF_RECOVERY[w]+"issue",{"current_password":NEW,"otp":fresh()},wt)["recovery_code"]
            body={"handle":HANDLE,"recovery_code":code,"new_password":spw,"otp":fresh()}
            call(STAFF_RECOVERY[a]+"recover",body,status=403)
            body["otp"]=fresh();call(STAFF_RECOVERY[w]+"recover",body)
            staff(w,"account",{},wt,status=403);staff(a,"account",{},st,status=403)
            body["otp"]=fresh();call(STAFF_RECOVERY[w]+"recover",body,status=403)
            sf=staff(a,"login",{"handle":HANDLE,"password":spw,"otp":fresh()})
            assert sf["actor_id"]==old["staff"] and sf["role"]=="volunteer"
            assert reg("account",{},at)["handle"]==HANDLE
            print("PASS: actual selected native Staff/attendee recovery, cross-client and bearer denial, replay/revocation and MFA, actor/role/order/badge continuity",flush=True)

def terminal(s,selected,eid,*,private=False):
    output=s.root/"recovery-operator-trust"
    command=[sys.executable,str(ROOT/"scripts/connected_bench_supervisor.py"),"--cache",str(s.cache.root),
        "--host-root",str(s.host),"--trusted-key",str(s.public),"--trusted-key-sha256",sha256(s.public.read_bytes()).hexdigest(),
        "--host-platform",HOST,"session","--selected-credential-evidence-sha256",s.evidence,
        "--selected-recovery-evidence-sha256",eid,"--bind","127.0.0.1","--client","127.0.0.1","--output",str(output),"--lifetime","60"]
    if private:command.append("--private-browser")
    master,slave=os.openpty();proc=subprocess.Popen(command,stdin=slave,stdout=slave,stderr=slave,close_fds=True);os.close(slave)
    buffer=b""
    try:
        until=monotonic()+60
        while b"1 Status | 8 Enroll persistent Staff TEST account" not in buffer and monotonic()<until:
            if select([master],[],[],.5)[0]:
                try:buffer+=os.read(master,8192)
                except OSError:break
            if proc.poll() is not None:break
        assert b"1 Status | 8 Enroll persistent Staff TEST account" in buffer,buffer.decode(errors="replace")
        os.write(master,b"0\n");assert proc.wait(timeout=20)==0
        info=json.loads((output/"connection.json").read_text())
        assert info["origin"].startswith("https://127.0.0.1:")
        assert sha256((output/"lfc-public-test-ca.der").read_bytes()).hexdigest()==info["certificate_sha256"]
        if private:
            browser=json.loads((output/"private-browser.json").read_text())
            assert browser["origin"].startswith("https://127.0.0.1:") and browser["network_scope"]=="loopback-only"
            assert sha256((output/"lfc-private-browser-ca.der").read_bytes()).hexdigest()==browser["certificate_sha256"]
    finally:
        if proc.poll() is None:proc.terminate();proc.wait(timeout=10)
        os.close(master)
    print("PASS: actual v3 supervisor terminal, exact staging, selected recovery listening and trust export/stop",flush=True)

def after(s,epoch,selected,eid):
    before=[sha256((s.generation/n/(n+".sqlite3")).read_bytes()).hexdigest() for n in ("staff","reg","website")]
    binding=sha256(private_read(s.host,"host-binding.json",4096)).hexdigest()
    supervisor=BenchSupervisor(s.cache,b"",None,s.host,TestHostRuntime(),None,None)
    with supervisor.session_release(inherit_lock=True) as (release,lease):
        assert release==selected
        with sealed_recovery_credentials(s.host,s.cache.root,s.cache.key,HOST,binding,release,s.evidence,eid,lease) as fd:
            subprocess.run([sys.executable,str(Path(__file__).resolve()),"child",str(fd),str(release),str(epoch+600),
                            str(s.root.parent/"native-only-test-ids.json")],pass_fds=(fd,lease),check=True,timeout=120)
    terminal(s,selected,eid)
    assert [sha256((s.generation/n/(n+".sqlite3")).read_bytes()).hexdigest() for n in ("staff","reg","website")]==before

if __name__=="__main__":
    if sys.argv[1]=="child":child(int(sys.argv[2]),Path(sys.argv[3]),int(sys.argv[4]),Path(sys.argv[5]))
    else:
        old,anchor,current,target=map(lambda x:Path(x).resolve(),sys.argv[1:])
        run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,post_reopen=lambda s,epoch:witness(s,epoch,target,after=after))
