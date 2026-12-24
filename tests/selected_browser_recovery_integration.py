"""Actual selected v3 private browser recovery sharing only owning data with native."""
from pathlib import Path
from tempfile import TemporaryDirectory
from hashlib import sha256
from http.client import HTTPSConnection
from urllib.parse import urlsplit,urlencode
from html.parser import HTMLParser
from zipfile import ZipFile
import json,subprocess,sys

ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from selected_credentials_integration import run,paths,HANDLE,NEW,SEED
from recovery_watcher_integration import witness
from selected_native_recovery_integration import terminal
from native_bench.selected_recovery_credentials import sealed_recovery_credentials,open_recovery_credentials
from bench_update.supervisor import BenchSupervisor
from bench_update.persistent_runtime import private_read
from stable_test_signing_supervisor_integration import HOST
from lfc_foundation.ecosystem.engine import TestHostRuntime
from lfc_foundation.values import encode_canonical

class Fields(HTMLParser):
    def __init__(self):super().__init__();self.values={}
    def handle_starttag(self,tag,attrs):
        values=dict(attrs)
        if tag=="input" and "value" in values:
            name=values.get("name") or values.get("id")
            if name:self.values[name]=values["value"]

def fields(page):
    parser=Fields();parser.feed(page);return parser.values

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
    old=json.loads(witness_path.read_bytes());now=[epoch];clock=lambda:now[0]
    def fresh():now[0]+=30;return otp(SEED,now[0]//30)
    with ZipFile(release/"lfc-foundation-0.1.0-dev.65-shared.zip") as archive:
        assets={n:archive.read(n) for n in ("js/lfc-presentation/navigation.mjs","js/lfc-presentation/render.mjs")}
    with TemporaryDirectory(prefix="lfc-selected-v3-browser-recovery-") as tmp:
        with build_selected_accounts(Path(tmp),stores,("127.0.0.1",("127.0.0.1",),900,True),clock=clock,
                browser_assets=assets,private_browser=True,recovery_artifacts={n:pp[n] for n in ("staff","reg")},
                recovery_website_artifact=pp["website"]) as state:
            gateway=state["gateway"];site=state["browser"];assert site["mode"]=="private" and site["network_scope"]=="loopback-only"
            def req(origin,ctx,path,body,headers,status):
                parsed=urlsplit(origin);conn=HTTPSConnection(parsed.hostname,parsed.port,context=ctx,timeout=10)
                try:
                    conn.request("GET" if body is None else "POST",path,body=body,headers=headers)
                    res=conn.getresponse();data=res.read();assert res.status==status,(path,res.status,status)
                    return data,dict(res.headers)
                finally:conn.close()
            native_tls=TlsClientPolicy(ca_file=gateway.certificate.with_suffix(".pem")).context()
            browser_tls=TlsClientPolicy(ca_file=site["certificate"].with_suffix(".pem")).context()
            def native(path,body=None,token=None,status=200):
                headers={}
                if token:headers["Authorization"]="Bearer "+token
                if body is not None:headers["Content-Type"]="application/json"
                data,_=req(gateway.origin,native_tls,path,encode_canonical(body) if body is not None else None,headers,status)
                return json.loads(data)
            def browser(path,form=None,cookie=None,status=200,origin=None):
                headers={}
                if cookie:headers["Cookie"]=cookie
                if form is not None:headers.update({"Content-Type":"application/x-www-form-urlencoded","Origin":origin or site["origin"]})
                raw,head=req(site["origin"],browser_tls,path,urlencode(form).encode() if form is not None else None,headers,status)
                return raw.decode(),head
            def login(realm,pw):
                path=f"/{realm}/signin";form={"csrf":fields(browser(path)[0])["csrf"],"handle":HANDLE,"password":pw}
                if realm=="staff":form["otp"]=fresh()
                _,head=browser(path,form,status=303)
                assert all(x in head["Set-Cookie"] for x in ("Secure","HttpOnly","SameSite=Strict"))
                return head["Set-Cookie"].split(";",1)[0]
            w="windows-staff";apw="Synthetic native rotated credential 94!"
            apnew="Synthetic browser recovered attendee 106!";spnew="Synthetic browser recovered Staff 107!"
            aa=native(ATTENDEE+"login",{"handle":HANDLE,"password":apw});at=aa["access_token"]
            staff=native(STAFF[w]+"login",{"handle":HANDLE,"password":NEW,"otp":fresh()});st=staff["access_token"]
            assert aa["actor_id"]==old["attendee"] and staff["actor_id"]==old["staff"] and staff["role"]=="volunteer"
            badge_args={"order_id":old["order"],"hold_id":old["hold"],"slot":1}
            badge=native(ATTENDEE+"registration/badge-issue",badge_args,at)["credential"]
            cookie=login("attendee",apw);path="/attendee/recovery-code"
            f=fields(browser(path,cookie=cookie)[0]);browser(path,{"nonce":f["nonce"],"csrf":f["csrf"],"current":apw},cookie,403,origin="https://synthetic.invalid")
            f=fields(browser(path,cookie=cookie)[0]);page,head=browser(path,{"nonce":f["nonce"],"csrf":f["csrf"],"current":apw},cookie)
            code=fields(page)["issued-code"];assert len(code)==43 and code not in str(head)
            native(ATTENDEE_RECOVERY+"recover",{"handle":HANDLE,"recovery_code":code,"new_password":apnew},status=403)
            path="/attendee/recover";f=fields(browser(path)[0])
            page,_=browser(path,{"nonce":f["nonce"],"handle":HANDLE,"code":code,"password":apnew,"confirm":apnew})
            assert "Recovery completed" in page
            native(ATTENDEE+"account",{},at,status=403)
            browser("/attendee",cookie=cookie,status=303)
            f=fields(browser(path)[0]);browser(path,{"nonce":f["nonce"],"handle":HANDLE,"code":code,"password":apnew,"confirm":apnew},status=403)
            at=native(ATTENDEE+"login",{"handle":HANDLE,"password":apnew})["access_token"]
            new_cookie=login("attendee",apnew)
            assert old["order"] in browser("/attendee/orders/"+old["order"],cookie=new_cookie)[0]
            assert native(ATTENDEE+"registration/badge-issue",badge_args,at)["credential"]==badge
            assert native(STAFF[w]+"account",{},st)["handle"]==HANDLE
            cookie=login("staff",NEW);path="/staff/recovery-code";f=fields(browser(path,cookie=cookie)[0])
            page,head=browser(path,{"nonce":f["nonce"],"csrf":f["csrf"],"current":NEW,"otp":fresh()},cookie)
            code=fields(page)["issued-code"];assert len(code)==43 and code not in str(head)
            native(STAFF_RECOVERY[w]+"recover",{"handle":HANDLE,"recovery_code":code,"new_password":spnew,"otp":fresh()},status=403)
            path="/staff/recover";f=fields(browser(path)[0])
            page,_=browser(path,{"nonce":f["nonce"],"handle":HANDLE,"code":code,"password":spnew,"confirm":spnew,"otp":fresh()})
            assert "Recovery completed" in page
            native(STAFF[w]+"account",{},st,status=403);browser("/staff",cookie=cookie,status=303)
            f=fields(browser(path)[0]);browser(path,{"nonce":f["nonce"],"handle":HANDLE,"code":code,"password":spnew,"confirm":spnew,"otp":fresh()},status=403)
            st=native(STAFF[w]+"login",{"handle":HANDLE,"password":spnew,"otp":fresh()})
            assert st["actor_id"]==old["staff"] and st["role"]=="volunteer"
            assert native(ATTENDEE+"account",{},at)["handle"]==HANDLE
            staff_cookie=login("staff",spnew);assert "Volunteer" in browser("/staff",cookie=staff_cookie)[0]
            print("PASS: selected Website38 private recovery, distinct browser/native codes, MFA, peer/origin and replay denial, all-session revocation, role/order/badge and realm continuity",flush=True)

def after(s,epoch,selected,eid):
    binding=sha256(private_read(s.host,"host-binding.json",4096)).hexdigest()
    before=[sha256((s.generation/n/(n+".sqlite3")).read_bytes()).hexdigest() for n in ("staff","reg","website")]
    supervisor=BenchSupervisor(s.cache,b"",None,s.host,TestHostRuntime(),None,None)
    with supervisor.session_release(inherit_lock=True) as (release,lease):
        assert release==selected
        with sealed_recovery_credentials(s.host,s.cache.root,s.cache.key,HOST,binding,release,s.evidence,eid,lease) as fd:
            subprocess.run([sys.executable,str(Path(__file__).resolve()),"child",str(fd),str(release),str(epoch+600),
                            str(s.root.parent/"native-only-test-ids.json")],pass_fds=(fd,lease),check=True,timeout=120)
    terminal(s,selected,eid,private=True)
    assert [sha256((s.generation/n/(n+".sqlite3")).read_bytes()).hexdigest() for n in ("staff","reg","website")]==before

if __name__=="__main__":
    if sys.argv[1]=="child":child(int(sys.argv[2]),Path(sys.argv[3]),int(sys.argv[4]),Path(sys.argv[5]))
    else:
        old,anchor,current,target=map(lambda x:Path(x).resolve(),sys.argv[1:])
        run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,post_reopen=lambda s,epoch:witness(s,epoch,target,after=after))
