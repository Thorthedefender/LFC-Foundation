"""Actual exact current-domain shared account gateway: synthetic workflows only."""
from http.client import HTTPSConnection
from urllib.parse import urlsplit
import json,os,subprocess
from hashlib import sha256
from zipfile import ZipFile

def verify_gateway(state,root,windows_probe=None,android_jar=None,android_probe=None):
    from lfc_foundation.security import TlsClientPolicy
    from lfc_foundation.values import encode_canonical,new_id
    from lfc_foundation.offline import QueueOperation
    gateway=state["gateway"];org,event=state["org"],state["event"]
    assert not (root/"proofs").exists()
    endpoint=urlsplit(gateway.origin);context=TlsClientPolicy(ca_file=gateway.certificate.with_suffix(".pem")).context()
    def call(method,path,body=None,token=None,extra=None):
        headers=dict(extra or {});data=encode_canonical(body) if body is not None else None
        if data is not None:headers["Content-Type"]="application/json"
        if token is not None:headers["Authorization"]="Bearer "+token
        conn=HTTPSConnection(endpoint.hostname,endpoint.port,context=context,timeout=8)
        try:
            conn.request(method,"/connection/v1/"+path,body=data,headers=headers)
            response=conn.getresponse()
            return response.status,json.loads(response.read())
        finally:conn.close()
    def ok(method,path,body=None,token=None):
        status,value=call(method,path,body,token)
        assert status==200,(method,path.rsplit("/",1)[-1],status)
        return value
    def pair(client):
        if state.get("pairing_cohort"):
            if client=="windows-staff":
                code=gateway.code(client,manual=True)
                assert len(code)==9 and code.startswith("1")
            else:
                from lfc_foundation.connector.pairing_envelope import PairingEnvelope
                envelope=PairingEnvelope.parse(gateway.qr(client).text())
                assert envelope.client==client and envelope.origin==gateway.origin and envelope.fingerprint==gateway.fingerprint
                code=envelope.code
        else:code=gateway.code(client)
        session=ok("POST",client+"/exchange",{"code":code})
        assert call("POST",client+"/exchange",{"code":code})[0]==403
        profile=ok("GET",client+"/profile",token=session["access_token"])
        assert (profile["org"],profile["event"],profile["expires_at"])==(org,event,session["expires_at"])
        assert profile["badge_key"]==state["badge_public_key"]
        return session["access_token"],profile,session["actor_id"]
    a,ap,actor=pair("android-attendee");w,wp,staff_actor=pair("windows-staff");s,sp,android_actor=pair("android-staff")
    assert actor!=staff_actor==android_actor and wp["device"]==state["windows_device"] and sp["device"]==state["android_device"]
    assert call("GET","windows-staff/profile",token=s)[0]==403
    assert call("GET","android-attendee/profile",token=w)[0]==403
    scope=f"/v1/orgs/{org}/events/{event}"
    def route(client,lane,domain):return client+"/provider/"+lane+domain
    def attendee(command,body):return ok("POST",route("android-attendee","android-attendee","/android-attendee"+scope+"/registration/"+command),body,a)
    def console(client,token,command,body):
        prefix="/staff" if client=="windows-staff" else "/android-staff"
        return ok("POST",route(client,client,prefix+scope+"/console/"+command),body,token)
    def offline(client,token,device,command,body):
        prefix="/staff" if client=="windows-staff" else "/android-staff"
        name=client.replace("-staff","-offline")
        return ok("POST",route(client,name,prefix+scope+"/offline-console/"+device+"/"+command),body,token)
    catalog=ok("GET","public/provider/android-attendee/public"+scope+"/catalog")
    assert len(catalog["tiers"])==1 and catalog["tiers"][0]["name"]=="Synthetic weekend pass"
    assert "Synthetic artist" in json.dumps(ok("GET","public/provider/staff-public/public/v1/events/"+event+"/vendors"))
    assert "Test venue information" in json.dumps(ok("GET","public/provider/website-public/public"+scope+"/content"))
    assert call("GET","public/provider/android-attendee/public"+scope+"/catalog",token=a)[0]==403
    assert attendee("onboard",{})=={"state":"verified"}
    owned=attendee("session-open",{})["session"];profile,hold,cart,order,payment=[new_id() for _ in range(5)]
    def reg(command,**fields):return attendee(command,{"session":owned,**fields})
    assert reg("profile-create",attendee_id=profile,display_name="Synthetic connected attendee")=={"state":"created"}
    assert reg("reserve",request_id=hold,tier_id=catalog["tiers"][0]["tier_id"],quantity=2,discount_code=None)["status"]=="held"
    assert reg("cart-create",cart_id=cart)=={"state":"created"}
    assert reg("cart-add",cart_id=cart,hold_id=hold)=={"state":"added"}
    assert reg("checkout",cart_id=cart,order_id=order)["state"]=="pending"
    assert reg("test-payment",order_id=order,payment_id=payment)["state"]=="captured"
    assert reg("receipt",order_id=order)["receipt_available"] is True
    first=reg("badge-issue",order_id=order,hold_id=hold,slot=1)
    second=reg("badge-issue",order_id=order,hold_id=hold,slot=2)
    assert first["badge_id"]!=second["badge_id"]
    assert console("windows-staff",w,"session-info",{})["actor_id"]==staff_actor
    assert console("android-staff",s,"session-info",{})["actor_id"]==staff_actor
    if state["round2_hr"]:
        from .hr_selftest import verify_hr
        verify_hr(console,call,route,scope,w,s,new_id)
    if state.get("attendance"):
        from .attendance_selftest import verify_attendance
        verify_attendance(console,call,route,scope,w,s,new_id)
    if state.get("role_cohort"):
        from .role_selftest import verify_role
        verify_role(console, call, route, scope, w, s)
    if state.get("department_cohort"):
        from .department_selftest import verify_department
        verify_department(console,call,route,scope,w,s,new_id)
    desk=lambda client,proof,action,resource,body:console(client,proof,"desk",{"action":action,"resource":resource,"body":body,"operation_id":new_id()})["result"]
    assert desk("windows-staff",w,"lookup",profile,{})["attendee_id"]==profile
    assert desk("android-staff",s,"checkin",new_id(),{"credential":first["credential"]})["status"]=="confirmed"
    assert desk("windows-staff",w,"checkin",new_id(),{"credential":first["credential"]})["status"]=="already-confirmed"
    if (android_jar is None)!=(android_probe is None):raise ValueError("Exact Android JAR and explicit probe required together.")
    if android_jar is not None:
        # Actual exact Android paired clients, no provider proof file. Legacy
        # cohort selectors still admit only their original Android22 probe.
        jar=android_jar.resolve();source=android_probe.resolve()
        allowed={"2fd2cd72a206e6526e9fe3611e21d8e2a16b246262bcb915c7556a015c87a0f0"}
        if state.get("wake_cohort"):allowed.add("756d50f2c9b62a24d2a867bd6c47deab56e739e70bef9b662925739b9630b2dd")
        if state.get("pairing_cohort"):
            allowed={"7e2f09bfe62d8b0af71a78ed946df3da108438cfa0884e8c7ccd4fd26c2114d6"}
        jar_sha=sha256(jar.read_bytes()).hexdigest()
        if (state.get("pairing_cohort") and gateway.local_attendee_available()
                and state.get("reviewed_provider_versions",{}).get("reg")=="0.1.0-dev.30"
                and jar_sha=="932d43c9aa83239ba0f6417c7533ac4349bcca24e26910a77fd597e81d53c81e"):
            if sha256(source.read_bytes()).hexdigest()!="e73359280fd0f1f84bf2e731ee7eb9522b63e1d9557d502acc1b441893547d24":
                raise ValueError("Exact reviewed Android26 paired probe required.")
            allowed.add(jar_sha)
        if (state.get("pairing_cohort") and gateway.local_staff_available()
                and (state.get("reviewed_provider_versions",{}).get("staff"),
                     state.get("reviewed_provider_versions",{}).get("reg")) in
                    (("0.1.0-dev.36","0.1.0-dev.30"),("0.1.0-dev.37","0.1.0-dev.31"))
                and jar_sha=="f2df3699d2d54fa20116b47e8621cb5e2ba4d08de85a9682d9da6c2ee6664288"):
            if sha256(source.read_bytes()).hexdigest()!="e73359280fd0f1f84bf2e731ee7eb9522b63e1d9557d502acc1b441893547d24":
                raise ValueError("Exact reviewed Android27 paired probe required.")
            allowed.add(jar_sha)
        if jar_sha not in allowed:
            raise ValueError("Exact reviewed Android paired artifact required.")
        probe=root/"android-paired-probe.json"
        fields={"origin":gateway.origin,"fingerprint":gateway.fingerprint,"staff_actor":staff_actor,
                "attendee_code":gateway.code("android-attendee",manual=True) if state.get("pairing_cohort") else gateway.code("android-attendee"),
                "staff_code":gateway.code("android-staff",manual=True) if state.get("pairing_cohort") else gateway.code("android-staff"),
                "attendee_ref":profile,"first_credential":first["credential"],"second_badge":second["badge_id"],
                "android_device":sp["device"],"windows_device":wp["device"]}
        fd=os.open(probe,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as out:json.dump(fields,out)
        classes=root/"android-paired-classes";classes.mkdir()
        subprocess.run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-Xlint:all","-Werror","-cp",str(jar),"-d",str(classes),str(source)],check=True,timeout=30)
        subprocess.run(["java","-cp",os.pathsep.join((str(classes),str(jar))),"lfc.android.PairedAccountGatewayProbe",str(probe)],check=True,timeout=50)
    assert console("windows-staff",w,"finance",{})["report"]["captured_minor"]==2000
    log=route("windows-staff","windows-logistics","/staff"+scope+"/logistics/")
    dashboard=ok("GET",log+"dashboard",token=w)
    task=next(row for row in dashboard["tasks"] if row["title"]=="Test Windows operations preparation")
    assert ok("POST",log+"task-advance",{"task":task["id"],"expected":task["revision"],"target":"in-progress"},w)=={"state":"in-progress"}
    assert next(r for r in console("android-staff",s,"operations-dashboard",{})["tasks"] if r["id"]==task["id"])["state"]=="in-progress"
    assert offline("windows-staff",w,wp["device"],"enroll",{})=={"state":"enrolled"}
    lease=offline("windows-staff",w,wp["device"],"lease",{"ttl":300})
    row=next(r for r in lease["badges"] if r["badge_id"]==second["badge_id"])
    assert all(r["badge_id"]!=first["badge_id"] for r in lease["badges"])
    if windows_probe is None:
        op=QueueOperation(new_id(),row["badge_id"],"reg.badge.checkin",row["revision"],lease["lease"]["issued_at"]).wire()
        ack=offline("windows-staff",w,wp["device"],"sync",{"lease":lease["lease"],"operation":op})
        assert ack["status"]=="confirmed" and offline("windows-staff",w,wp["device"],"sync",{"lease":lease["lease"],"operation":op})==ack
    else:
        # The exact staged Staff contract is independently compared by the Windows
        # probe launcher before invocation. No provider proof is exported.
        contract=root/"console-contract.json"
        with ZipFile(root.parent/"staff.pyz") as archive:contract.write_bytes(archive.read("staff_system/console/console-v1.json"))
        probe=root/"windows-paired-probe.json"
        fields={"origin":gateway.origin,"fingerprint":gateway.fingerprint,"certificate":str(gateway.certificate),
                "org":org,"event":event,"actor":staff_actor,"code":gateway.code("windows-staff",manual=True) if state.get("pairing_cohort") else gateway.code("windows-staff"),
                "paired_device":wp["device"],"other_device":sp["device"],"attendee_ref":profile,
                "badge_id":second["badge_id"],"lookup_operation":new_id(),"sync_operation":new_id(),"console_contract":str(contract),"round2_hr":state["round2_hr"]}
        fd=os.open(probe,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as out:json.dump(fields,out)
        subprocess.run([str(windows_probe.resolve()),str(probe)],check=True,timeout=50)
    assert desk("android-staff",s,"checkin",new_id(),{"credential":second["credential"]})["status"]=="already-confirmed"
    assert offline("android-staff",s,sp["device"],"enroll",{})=={"state":"enrolled"}
    assert not offline("android-staff",s,sp["device"],"lease",{"ttl":300})["badges"]
    wrong=route("windows-staff","windows-offline","/staff"+scope+"/offline-console/"+sp["device"]+"/enroll")
    assert call("POST",wrong,{},w)[0]==403
    assert call("POST",route("windows-staff","windows-staff","/staff"+scope+"/console/session-info"),{},w,
                {"X-LFC-Reg-Proof":"not-allowed"})[0]==403
    assert offline("android-staff",s,sp["device"],"revoke",{})=={"state":"revoked"}
    assert offline("windows-staff",w,wp["device"],"revoke",{})=={"state":"revoked"}
    if state.get("hr_identity"):
        from .identity_hr_selftest import verify_identity_hr
        verify_identity_hr(console,call,route,scope,w,s,new_id,state["fixture_epoch_base"])
    assert reg("session-close")=={"state":"closed"}
    if state.get("pairing_cohort"):
        # Physical Windows logout closes the executable. On an isolated
        # ordinary TEST fixture also prove the server-side session boundary
        # and a fresh pairing's continuity, without changing authentication.
        old_windows=w
        other_profiles={client:ok("GET",client+"/profile",token=token)
                        for client,token in (("android-staff",s),("android-attendee",a))}
        assert ok("POST","windows-staff/logout",{},old_windows)=={"status":"logged-out"}
        assert call("GET","windows-staff/profile",token=old_windows)[0]==403
        assert call("POST",route("windows-staff","windows-staff","/staff"+scope+"/console/session-info"),
                    {},old_windows)[0]==403
        for client,token in (("android-staff",s),("android-attendee",a)):
            observed=ok("GET",client+"/profile",token=token)
            earlier=other_profiles[client]
            # Compare the immediately preceding observation; earlier fixture
            # steps intentionally advance state, independent of logout.
            assert observed["fixture_epoch"]>=earlier["fixture_epoch"]
            changed=sorted(k for k in set(observed)|set(earlier)
                           if k!="fixture_epoch" and observed.get(k)!=earlier.get(k))
            assert not changed,("Independent paired profile changed",client,changed)
        w,repaired,repaired_actor=pair("windows-staff")
        assert w!=old_windows and repaired_actor==staff_actor and repaired["device"]==wp["device"]
        assert console("windows-staff",w,"session-info",{})["actor_id"]==staff_actor
        assert desk("windows-staff",w,"lookup",profile,{})["attendee_id"]==profile
        assert call("GET","windows-staff/profile",token=old_windows)[0]==403
        print("Ordinary paired TEST Windows logout revocation, independently active Android sessions, fresh re-pair and same-event desk continuity passed.")
    for client,token in (("android-attendee",a),("windows-staff",w),("android-staff",s)):
        assert ok("POST",client+"/logout",{},token)=={"status":"logged-out"}
        assert call("GET",client+"/profile",token=token)[0]==403
    assert not (root/"proofs").exists()
    print("Actual common-runtime one-origin account fixture: no provider proof files, independent client pairing, public Website/catalog/program, synthetic checkout and two badges, paired desk/finance, cross-native workboard, offline enrollment/lease/exact replay/revocation and logout passed.")
