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
    from native_bench.selected_browser import WEBSITE35,WEBSITE36
    combined=stores.website_artifact_sha256==WEBSITE36
    private_browser=phase=="reopen" and stores.website_artifact_sha256 in (WEBSITE35,WEBSITE36)
    assets=None
    if phase=="reopen":
        from zipfile import ZipFile
        with ZipFile(release/"lfc-foundation-0.1.0-dev.65-shared.zip") as archive:
            assets={name:archive.read(name) for name in ("js/lfc-presentation/navigation.mjs","js/lfc-presentation/render.mjs")}
    with TemporaryDirectory(prefix="lfc-selected-native-session-") as td:
        with build_selected_accounts(Path(td),stores,("127.0.0.1",("127.0.0.1",),600 if combined else 180,True),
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
            from native_bench.selected_staff_reviewers import NAME as REVIEWERS
            from staff_system.identity.local_credentials import ISSUER
            from contextlib import closing
            import sqlite3
            def reviewer_count():
                with closing(sqlite3.connect((stores.staff/"staff.sqlite3").as_uri()+"?mode=ro",uri=True)) as db:
                    return db.execute("SELECT count(*) FROM staff_memberships m JOIN staff_identities i ON i.actor_id=m.actor_id "
                        "WHERE m.org_id=? AND m.edition_id=? AND m.role='fixture-admin' AND i.issuer=?",
                        (plan["org"],plan["event"],ISSUER)).fetchone()[0]
            assert reviewer_count()==2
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
                reviewer_path=stores.staff.parent/REVIEWERS
                saved=reviewer_path.with_suffix(".witness")
                reviewer_path.rename(saved)
                try:
                    denied(lambda:prepare_staff_scope(stores,confirm_test=True,clock=clock))
                    assert not reviewer_path.exists() and reviewer_count()==2
                finally:saved.rename(reviewer_path)
                raw_reviewers=reviewer_path.read_bytes()
                altered=json.loads(raw_reviewers);altered["reviewer_plan"]["reviewers"][0]["subject"]=new_id()
                reviewer_path.write_bytes(encode_canonical(altered))
                try:denied(lambda:prepare_staff_scope(stores,confirm_test=True,clock=clock))
                finally:reviewer_path.write_bytes(raw_reviewers)
                assert prepare_staff_scope(stores,confirm_test=True,clock=clock)==plan
                assert reviewer_count()==2
                assert reg("create",{"handle":HANDLE,"password":PASSWORD},status=201)=={"state":"created"}
                state["staff_training"].enroll(HANDLE,SecretValue(PASSWORD.encode()),SecretValue(SEED),
                                               SecretValue(otp_code().encode()),"volunteer")
                state["staff_training"].enroll("test-second-staff",SecretValue(PASSWORD.encode()),SecretValue(SEED),
                                               SecretValue(otp_code().encode()),"volunteer")
                assert reviewer_count()==2
                staff("windows-staff","login",{"handle":HANDLE,"password":PASSWORD,"otp":otp_code()},status=403)
                epoch+=30
            pw=NEW if phase=="reopen" else PASSWORD
            a=reg("login",{"handle":HANDLE,"password":pw})
            at=a["access_token"]
            client="android-staff" if phase=="reopen" else "windows-staff"
            b=staff(client,"login",{"handle":HANDLE,"password":pw,"otp":otp_code()})
            bt=b["access_token"]
            assert b["role"]==("registration-desk" if phase=="reopen" else "volunteer") and a["badge_key"]==state["badge_public_key"]
            reg("account",{},bt,status=403)
            staff(client,"account",{},at,status=403)
            staff("android-staff" if client=="windows-staff" else "windows-staff","account",{},bt,status=403)
            if phase=="reopen":
                staff(client,"console/shifts",{},bt,status=403)
            else:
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
                                             native=lambda cmd,body,token=None,status=200:reg(cmd,body,token,status),combined=combined)
                at=replacement
                if combined:
                    from selected_staff_browser_witness import verify_staff_browser
                    def advance():
                        nonlocal epoch
                        epoch+=30
                    staff_witness=verify_staff_browser(state["browser"],HANDLE,NEW,bt,
                        native=lambda cmd,body,token=None,status=200:staff(client,cmd,body,token,status),
                        attendee=lambda:reg("account",{},at),otp_code=otp_code,advance=advance)
                    # A fresh selected role review must revoke the latest browser and native access.
                    bt,verify_role_revoked=staff_witness
                with state["staff_training"].role_review() as review:
                    preview=review.preview(HANDLE,"volunteer")
                    assert preview.before=="registration-desk" and preview.revision==1
                    assert review.commit(preview,confirmed=True)=={"handle":HANDLE,"role":"volunteer","state":"updated"}
                staff(client,"account",{},bt,status=403)
                if combined:verify_role_revoked()
                epoch+=30
                restored=staff(client,"login",{"handle":HANDLE,"password":NEW,"otp":otp_code()})
                assert restored["role"]=="volunteer"
                bt=restored["access_token"]
                assert any(r["id"]==plan["shift"] for r in staff(client,"console/shifts",{},bt)["items"])
                assert reviewer_count()==2
                print("PASS: signed selected role persisted and exact reverse review revoked old native proof",flush=True)
            if phase=="rotate":
                # Explicit ordinary-role preview, stale/tampered/unchecked
                # review denial, owning dual review, then fresh MFA required.
                from dataclasses import replace
                with state["staff_training"].role_review() as review:
                    assert any(r["handle"]==HANDLE and r["role"]=="volunteer" for r in review.roster())
                    staff(client,"account",{},review._requester,status=403)
                    call(PREFIXES[client]+"console/hr-role-roster",{},bt,status=404)
                    denied(lambda:review.preview(HANDLE,"manager"))
                    preview=review.preview(HANDLE,"registration-desk")
                    denied(lambda:review.commit(preview,confirmed=False))
                    denied(lambda:review.commit(replace(preview,review="0"*64),confirmed=True))
                    assert review.commit(preview,confirmed=True)=={"handle":HANDLE,"role":"registration-desk","state":"updated"}
                    denied(lambda:review.commit(preview,confirmed=True))
                staff(client,"account",{},bt,status=403)
                epoch+=30
                changed=staff(client,"login",{"handle":HANDLE,"password":PASSWORD,"otp":otp_code()})
                assert changed["role"]=="registration-desk"
                bt=changed["access_token"]
                staff(client,"console/shifts",{},bt,status=403)
                assert reviewer_count()==2
                assert reg("change-password",{"current_password":PASSWORD,"new_password":NEW},at)["login_required"]
                epoch+=30
                assert staff(client,"change-password",{"current_password":PASSWORD,"new_password":NEW,"otp":otp_code()},bt)["login_required"]
                reg("account",{},at,status=403);staff(client,"account",{},bt,status=403)
            else:
                assert reg("logout",{},at)=={"state":"closed"}
                assert staff(client,"logout",{},bt)=={"state":"closed"}
                reg("account",{},at,status=403);staff(client,"account",{},bt,status=403)
            # Fixed read-only aggregate access to actual selected persisted DBs.
            from hashlib import sha256
            files=[stores.staff/"staff.sqlite3",stores.reg/"reg.sqlite3",stores.staff.parent/"website"/"website.sqlite3"]
            before=[sha256(path.read_bytes()).hexdigest() for path in files]
            report=state["data_status"]()
            assert report["read_only"] is True and not report["live_service_health_checked"]
            assert set(report["stores"])=={"staff","reg","website"}
            counts=report["stores"]
            assert counts["staff"]["counts"]["active_invited_local_staff"]==2
            assert counts["staff"]["counts"]["committed_role_changes"]=={"create":0,"rotate":1,"reopen":2}[phase]
            assert counts["reg"]["counts"]["event_profiles"]==1
            assert counts["reg"]["counts"]["confirmed_free_orders"]==1
            assert counts["reg"]["counts"]["event_badges"]==1
            assert counts["reg"]["counts"]["generation_local_attendee_accounts"]>=1
            assert before==[sha256(path.read_bytes()).hexdigest() for path in files]
            serialized=json.dumps(report)
            assert HANDLE not in serialized and PASSWORD not in serialized and "verifier" not in serialized
            print("PASS: selected owning DB integrity/schema/aggregate status, read-only bytes unchanged",flush=True)
        print("PASS: actual selected native HTTPS account session",phase,flush=True)


if __name__=="__main__":
    if sys.argv[1]=="child":
        child(int(sys.argv[2]),Path(sys.argv[3]),sys.argv[4],int(sys.argv[5]),Path(sys.argv[6]),Path(sys.argv[7]))
    else:
        from native_bench.selected_browser import WEBSITE35,WEBSITE36
        private=json.loads(Path(sys.argv[3]).read_text())["components"]["website-service"]["sha256"] in (WEBSITE35,WEBSITE36)
        args=[Path(x).resolve() for x in sys.argv[1:]]
        if len(args) not in (3,4):raise ValueError("Three exact recipes, optional interim successor required")
        run(*args[:3],child_script=Path(__file__).resolve(),step=90,operator_probe=True,
            onsite_browser_probe=not private,private_browser_probe=private,role_probe=True,tiles_probe=True,
            interim_recipe=args[3] if len(args)==4 else None)
