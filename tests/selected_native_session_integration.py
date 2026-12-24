"""Actual native HTTPS account-only session across selected signed successor."""
from pathlib import Path
from tempfile import TemporaryDirectory
from http.client import HTTPSConnection
from urllib.parse import urlsplit
import json
import sys

from selected_credentials_integration import ROOT, run, paths, denied, HANDLE, PASSWORD, NEW, SEED
from native_bench.selected_credentials import open_selected_credentials
from lfc_foundation.values import encode_canonical,new_id


def child(fd,release,phase,epoch,cert,key):
    providers=paths(release)
    stores=open_selected_credentials(fd,release,providers)
    sys.path[:0]=[str(p) for p in providers.values()]
    from lfc_foundation.security import SecretValue,TlsClientPolicy
    from staff_system.identity.local_mfa import otp
    from native_bench.selected_account_providers import build_selected_accounts
    from native_bench.local_attendee_gateway import PREFIX
    from native_bench.local_staff_gateway import PREFIXES
    clock=lambda:epoch
    private_witness=cert.parent/"native-only-test-ids.json"
    from native_bench.selected_browser import WEBSITE35
    private_browser=phase=="reopen" and stores.website_artifact_sha256==WEBSITE35
    assets=None
    if phase=="reopen":
        from zipfile import ZipFile
        with ZipFile(release/"lfc-foundation-0.1.0-dev.65-shared.zip") as archive:
            assets={name:archive.read(name) for name in ("js/lfc-presentation/navigation.mjs","js/lfc-presentation/render.mjs")}
    with TemporaryDirectory(prefix="lfc-selected-native-session-") as td:
        with build_selected_accounts(Path(td),stores,("127.0.0.1",("127.0.0.1",),180,True),
                                     prepare=phase=="create",clock=clock,browser_assets=assets,private_browser=private_browser) as state:
            gateway=state["gateway"];plan=state["plan"]
            context=TlsClientPolicy(ca_file=gateway.certificate.with_suffix(".pem")).context()
            endpoint=urlsplit(gateway.origin)
            def call(path,body=None,token=None,status=200,extra=None):
                head=dict(extra or {})
                raw=encode_canonical(body) if body is not None else None
                if raw is not None:head["Content-Type"]="application/json"
                if token is not None:head["Authorization"]="Bearer "+token
                conn=HTTPSConnection(endpoint.hostname,endpoint.port,context=context,timeout=10)
                try:
                    conn.request("GET" if body is None else "POST",path,body=raw,headers=head)
                    res=conn.getresponse();data=json.loads(res.read())
                    assert res.status==status,(path,res.status,status,data)
                    return data
                finally:conn.close()
            def reg(cmd,body=None,token=None,status=200):
                return call(PREFIX+cmd,body,token,status)
            def staff(client,cmd,body=None,token=None,status=200):
                return call(PREFIXES[client]+cmd,body,token,status)
            def otp_code():return otp(SEED,clock()//30)
            assert not gateway.manual_available("windows-staff") and not gateway.qr_available("android-attendee")
            call("/connection/v1/windows-staff/exchange",{"code":"000000000"},status=404)
            call("/connection/v1/android-attendee/profile",status=404)
            call(PREFIX+"status",status=403,extra={"Origin":"https://synthetic.invalid"})
            assert reg("status")["scope"]=={"org":plan["org"],"event":plan["event"]}
            assert staff("android-staff","status")["scope"]=={"org":plan["org"],"event":plan["event"]}
            catalog=call("/connection/v1/public/provider/android-attendee/public/v1/orgs/"+plan["org"]+"/events/"+plan["event"]+"/catalog")
            assert len(catalog["tiers"])==1 and catalog["tiers"][0]["tier_id"]==plan["tier"]
            if phase=="create":
                from native_bench.selected_training import PLAN,prepare_staff_scope,read_training_scope
                plan_path=stores.staff.parent/PLAN
                backup=plan_path.with_suffix(".witness")
                plan_path.rename(backup)
                try:
                    denied(lambda:read_training_scope(stores,clock=clock))
                    denied(lambda:prepare_staff_scope(stores,confirm_test=True,clock=clock))
                    assert not plan_path.exists()
                finally:backup.rename(plan_path)
                assert read_training_scope(stores,clock=clock)==plan
                assert reg("create",{"handle":HANDLE,"password":PASSWORD},status=201)=={"state":"created"}
                state["staff_training"].enroll(HANDLE,SecretValue(PASSWORD.encode()),SecretValue(SEED),
                                               SecretValue(otp_code().encode()),"volunteer")
                staff("windows-staff","login",{"handle":HANDLE,"password":PASSWORD,"otp":otp_code()},status=403)
                epoch+=30
            pw=NEW if phase=="reopen" else PASSWORD
            a=reg("login",{"handle":HANDLE,"password":pw})
            at=a["access_token"]
            client="android-staff" if phase=="reopen" else "windows-staff"
            b=staff(client,"login",{"handle":HANDLE,"password":pw,"otp":otp_code()})
            bt=b["access_token"]
            assert b["role"]=="volunteer" and a["badge_key"]==state["badge_public_key"]
            reg("account",{},bt,status=403)
            staff(client,"account",{},at,status=403)
            staff("android-staff" if client=="windows-staff" else "windows-staff","account",{},bt,status=403)
            shifts=staff(client,"console/shifts",{},bt)
            assert any(r["id"]==plan["shift"] for r in shifts["items"])
            if phase=="create":
                profile,hold,cart,order=(new_id() for _ in range(4))
                assert reg("registration/profile-create",{"attendee_id":profile,"display_name":"Synthetic persistent attendee"},at)=={"state":"created"}
                assert reg("registration/reserve",{"request_id":hold,"tier_id":plan["tier"],"quantity":1,"discount_code":None},at)["status"]=="held"
                assert reg("registration/cart-create",{"cart_id":cart},at)=={"state":"created"}
                assert reg("registration/cart-add",{"cart_id":cart,"hold_id":hold},at)=={"state":"added"}
                assert reg("registration/checkout",{"cart_id":cart,"order_id":order},at)["state"]=="confirmed"
                assert reg("registration/badge-issue",{"order_id":order,"hold_id":hold,"slot":1},at)["credential"]
                assert reg("registration/test-payment",{"order_id":order,"payment_id":new_id()},at)=={"state":"payment-unavailable"}
                assert staff(client,"console/shift-apply",{"shift":plan["shift"]},bt)["state"]=="pending"
                private_witness.write_bytes(encode_canonical({"profile":profile,"order":order,"hold":hold,
                    "attendee":a["actor_id"],"staff":b["actor_id"],"org":plan["org"],"event":plan["event"],"badge":a["badge_key"]}))
                private_witness.chmod(0o600)
            else:
                witness=json.loads(private_witness.read_bytes())
                assert (a["actor_id"],b["actor_id"],plan["org"],plan["event"],a["badge_key"])==(
                    witness["attendee"],witness["staff"],witness["org"],witness["event"],witness["badge"])
                assert reg("registration/profile-current",{},at)["profile"]["attendee_id"]==witness["profile"]
                receipt=reg("registration/receipt",{"order_id":witness["order"]},at)
                assert receipt["receipt_available"] is True
                assert reg("registration/badge-issue",{"order_id":witness["order"],"hold_id":witness["hold"],"slot":1},at)["credential"]
            if phase=="reopen":
                assert state["browser"]["mode"]==("private" if private_browser else "onsite")
                assert state["browser"]["network_scope"]=="loopback-only"
                from selected_browser_witness import verify_browser
                replacement=verify_browser(state["browser"],HANDLE,NEW,witness["profile"],witness["order"],at,
                                             native=lambda cmd,body,token=None,status=200:reg(cmd,body,token,status))
                at=replacement
            if phase=="rotate":
                assert reg("change-password",{"current_password":PASSWORD,"new_password":NEW},at)["login_required"]
                epoch+=30
                assert staff(client,"change-password",{"current_password":PASSWORD,"new_password":NEW,"otp":otp_code()},bt)["login_required"]
                reg("account",{},at,status=403);staff(client,"account",{},bt,status=403)
            else:
                assert reg("logout",{},at)=={"state":"closed"}
                assert staff(client,"logout",{},bt)=={"state":"closed"}
                reg("account",{},at,status=403);staff(client,"account",{},bt,status=403)
        print("PASS: actual selected native HTTPS account session",phase,flush=True)


if __name__=="__main__":
    if sys.argv[1]=="child":
        child(int(sys.argv[2]),Path(sys.argv[3]),sys.argv[4],int(sys.argv[5]),Path(sys.argv[6]),Path(sys.argv[7]))
    else:
        from native_bench.selected_browser import WEBSITE35
        private=json.loads(Path(sys.argv[3]).read_text())["components"]["website-service"]["sha256"]==WEBSITE35
        run(*(Path(x).resolve() for x in sys.argv[1:]),child_script=Path(__file__).resolve(),step=60,operator_probe=True,onsite_browser_probe=not private,private_browser_probe=private)
