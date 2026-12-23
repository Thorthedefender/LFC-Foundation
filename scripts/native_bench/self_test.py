"""Development-only actual portable native/legacy audience integration."""
from hashlib import sha256
from pathlib import Path
from http.client import HTTPSConnection
import json,subprocess,tempfile,os
from base64 import b64encode
from time import monotonic,sleep
from lfc_foundation.security import TlsClientPolicy
from lfc_foundation.values import encode_canonical

ANDROID21_JAR="3d20f7efb9bd0f66308216d198478130c068bc9e847adb3b0d63372905e600d3"
OWNER11_JAR="1da5ef789827528caed18dd4c97d76c730f15da603834d9791a5ad0e2d41daa5"

def self_test(state,root,ca,ports,jar,owner_jar,owner_proofs,release_id):
    if jar is None or sha256(jar.read_bytes()).hexdigest()!=ANDROID21_JAR:raise ValueError("Exact Android21 portable test candidate required.")
    jar=jar.absolute()
    if owner_jar is None or sha256(owner_jar.read_bytes()).hexdigest()!=OWNER11_JAR:raise ValueError("Exact owner Android11 portable test candidate required.")
    owner_jar=owner_jar.absolute()
    with tempfile.TemporaryDirectory(prefix="lfc-unified-client-") as temp:
        classes=Path(temp)
        subprocess.run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-source","8","-target","8","-Xlint:all,-options","-Werror","-cp",str(jar),"-d",str(classes),str(Path(__file__).with_name("UnifiedBenchTest.java"))],check=True,timeout=40)
        origin=lambda lane:f"https://127.0.0.1:{ports[lane]}"
        proofs=root/"proofs"
        subprocess.run(["java","-cp",str(jar)+os.pathsep+str(classes),"lfc.bench.UnifiedBenchTest",*[origin(lane) for lane in ("android-attendee","android-staff","android-offline","staff-public","website-public")],
                        state["org"],state["event"],str(ca),*[str(proofs/(name+".txt")) for name in ("android-attendee","android-staff","android-reg-staff","windows-staff")],state["android_device"],b64encode(bytes.fromhex(state["badge_public_key"])).decode(),str(state["fixture_epoch_base"]),str(state["wall_epoch_base"])],check=True,timeout=70)
        context=TlsClientPolicy(ca_file=ca).context()
        scope=f"/staff/v1/orgs/{state['org']}/events/{state['event']}"
        def request(lane,path,method,proof,reg=None,body=None):
            header={"Authorization":"Bearer "+proof}
            if reg:header["X-LFC-Reg-Proof"]=reg
            if body is not None:body=encode_canonical(body);header["Content-Type"]="application/json"
            c=HTTPSConnection("127.0.0.1",ports[lane],context=context,timeout=5)
            try:
                c.request(method,path,body=body,headers=header);r=c.getresponse();return r.status,json.loads(r.read())
            finally:c.close()
        proof=lambda name:(proofs/(name+".txt")).read_text().strip()
        session=request("windows-staff",scope+"/console/session-info","POST",proof("windows-staff"),body={})
        assert session[0]==200 and session[1]["staff_mfa"] is True
        assert request("windows-staff",scope+"/console/session-info","POST",proof("android-staff"),body={})[0]!=200
        android_scope=scope.replace("/staff/","/android-staff/",1)
        for read in ("program-admin","vendor-admin","operations-dashboard","task-advance"):
            assert request("android-staff",android_scope+"/console/"+read,"POST",proof("windows-staff"),body={})[0]!=200
            assert request("android-staff",android_scope+"/console/"+read,"POST",proof("android-staff"),proof("android-reg-staff"),{})[0]==400
        for denied in ("vendor-review","task-create","equipment-checkout","announcement-publish"):
            assert request("android-staff",android_scope+"/console/"+denied,"POST",proof("android-staff"),body={})[0]==404
        # Same actor has distinct proof audiences; shift application is one owning request.
        code,shifts=request("windows-staff",scope+"/console/shifts","POST",proof("windows-staff"),body={})
        assert code==200 and len(shifts["items"])==1
        shift=shifts["items"][0]
        assert shift["name"]=="Test registration desk" and shift["capacity"]==4
        apply={"shift":shift["id"]}
        assert request("windows-staff",scope+"/console/shift-apply","POST",proof("android-staff"),body=apply)[0]!=200
        win_request=request("windows-staff",scope+"/console/shift-apply","POST",proof("windows-staff"),body=apply)
        android_request=request("android-staff",android_scope+"/console/shift-apply","POST",proof("android-staff"),body=apply)
        assert win_request==android_request and win_request[0]==200 and win_request[1]["state"]=="pending"
        # Same actor may not review their own request. Manager assigns another current member.
        assert request("windows-staff",scope+"/console/shift-review","POST",proof("windows-staff"),body={"request_id":win_request[1]["id"],"approve":True})[0]==403
        code,directory=request("windows-staff",scope+"/console/directory","POST",proof("windows-staff"),body={})
        assert code==200
        member=next(m for m in directory["items"] if m["state"]=="active" and m["actor_id"]!=session[1]["actor_id"])
        assignment={"shift":shift["id"],"member":member["membership_id"]}
        assert request("windows-staff",scope+"/console/shift-assign","POST",proof("windows-staff"),body=assignment)==(200,{"state":"assigned"})
        assert request("windows-staff",scope+"/console/shift-assign","POST",proof("windows-staff"),body=assignment)==(200,{"state":"already-assigned"})
        print("Actual distinct native proof shift request returns one owning reference; self-review denied and separate manager assignment idempotent.")
        # The two native lanes must see the same owning task state while keeping proofs separate.
        logroute=scope+"/logistics/"
        windows_dashboard=request("windows-logistics",logroute+"dashboard","GET",proof("windows-staff"))
        assert windows_dashboard[0]==200
        tasks={row["title"]:row for row in windows_dashboard[1]["tasks"]}
        assert tasks["Test desk preparation"]["state"]=="completed" and tasks["Test desk preparation"]["revision"]==2
        win=tasks["Test Windows operations preparation"]
        assert win["state"]=="assigned" and win["revision"]==0
        advance={"task":win["id"],"expected":win["revision"],"target":"in-progress"}
        assert request("windows-logistics",logroute+"task-advance","POST",proof("android-staff"),body=advance)[0]!=200
        assert request("windows-logistics",logroute+"task-advance","POST",proof("windows-staff"),proof("windows-reg-staff"),advance)[0]==400
        assert request("windows-logistics",logroute+"task-advance","POST",proof("windows-staff"),body=advance)==(200,{"state":"in-progress"})
        assert request("windows-logistics",logroute+"task-advance","POST",proof("windows-staff"),body=advance)[0]==409
        cross=request("android-staff",android_scope+"/console/operations-dashboard","POST",proof("android-staff"),body={})
        assert cross[0]==200
        row=next(row for row in cross[1]["tasks"] if row["id"]==win["id"])
        assert row["state"]=="in-progress" and row["revision"]==1
        assert request("android-staff",android_scope+"/console/task-advance","POST",proof("android-staff"),body={"task":win["id"],"expected":1,"target":"completed"})==(200,{"state":"completed"})
        end=request("windows-logistics",logroute+"dashboard","GET",proof("windows-staff"))
        assert end[0]==200 and next(row for row in end[1]["tasks"] if row["id"]==win["id"])["state"]=="completed"
        print("Actual shared Android and Windows owning workboard revision interoperability, separate proofs, stale replay denial passed.")
        # A manager's internal notice mutation is visible to both native clients;
        # no external announcement delivery, no extra Android mutation authority.
        from lfc_foundation.values import new_id
        notice_id=new_id();notice={"announcement":notice_id,"title":"Synthetic cross-native notice","body":"Test-only internal workboard information"}
        assert request("windows-logistics",logroute+"announcement-publish","POST",proof("android-staff"),body=notice)[0]!=200
        assert request("windows-logistics",logroute+"announcement-publish","POST",proof("windows-staff"),body=notice)==(200,{"state":"published"})
        assert request("windows-logistics",logroute+"announcement-publish","POST",proof("windows-staff"),body=notice)==(200,{"state":"published"})
        code,notice_view=request("android-staff",android_scope+"/console/operations-dashboard","POST",proof("android-staff"),body={})
        assert code==200
        current=[r for r in notice_view["announcements"] if r["id"]==notice_id]
        assert current==[{"id":notice_id,"title":notice["title"],"body":notice["body"]}]
        assert request("android-staff",android_scope+"/console/announcement-retract","POST",proof("android-staff"),body={"announcement":notice_id})[0]==404
        assert request("windows-logistics",logroute+"announcement-retract","POST",proof("windows-staff"),body={"announcement":notice_id})==(200,{"state":"retracted"})
        code,notice_view=request("android-staff",android_scope+"/console/operations-dashboard","POST",proof("android-staff"),body={})
        assert code==200 and not any(r["id"]==notice_id for r in notice_view["announcements"])
        print("Actual internal test notice publish / same-ID replay / withdrawal and cross-native owning view, no external delivery.")

        path=scope+"/offline-console/"+state["windows_device"]+"/enroll"
        assert request("windows-offline",path,"POST",proof("windows-staff"),proof("windows-reg-staff"),{})[0]==200
        assert request("windows-offline",path.replace(state["windows_device"],state["android_device"]),"POST",proof("windows-staff"),proof("windows-reg-staff"),{})[0]==404
        android_owner=(owner_proofs/"android-test-proof.txt").read_text()
        windows_owner=(owner_proofs/"windows-test-proof.txt").read_text()
        def owner(client,command,proof,body=None,device=None):
            target=device or state[client+"_owner_device"]
            path=f"/owner/v1/{client}/orgs/{state['org']}/events/{state['event']}/devices/{target}/{command}"
            return request(client+"-owner",path,"POST",proof,body={} if body is None else body)
        assert owner("android","enroll",windows_owner)[0]==403
        assert owner("android","enroll",android_owner,device=state["windows_owner_device"])[0]==404
        assert owner("windows","enroll",android_owner)[0]==403
        assert owner("windows","enroll",windows_owner)[0]==200
        ws=owner("windows","session-open",windows_owner)[1]["session"]
        assert owner("android","summary-status",android_owner,{"session":ws})[0]==403
        code,inventory=owner("windows","targets-list",windows_owner,{"session":ws})
        assert code==200
        server=next(row["target_id"] for row in inventory["targets"] if row["kind"]=="server")
        code,diagnostics=owner("windows","server-diagnostics",windows_owner,{"session":ws,"target_id":server})
        assert code==200 and diagnostics["target_id"]==server and diagnostics["worker_status"]=="running"
        host=diagnostics["host_sample"];m=host["metrics"]
        assert host["status"]=="ready" and (host["org_id"],host["event_id"])==(state["org"],state["event"])
        assert set(m)=={"architecture","logical_cpus","memory_total_kib","memory_available_kib","fixture_disk_total_bytes","fixture_disk_free_bytes","os_uptime_seconds","load_1_milli","load_5_milli","load_15_milli"}
        assert m["architecture"] in ("x86_64","armv7l","aarch64") and 0<=m["memory_available_kib"]<=m["memory_total_kib"] and 0<=m["fixture_disk_free_bytes"]<=m["fixture_disk_total_bytes"]
        assert owner("android","server-diagnostics",android_owner,{"session":ws,"target_id":server})[0]==403
        assert owner("windows","server-diagnostics",windows_owner,{"session":ws,"target_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"})[0]==403
        app=next(row["target_id"] for row in inventory["targets"] if row["kind"]=="application")
        db=next(row["target_id"] for row in inventory["targets"] if row["kind"]=="database")
        code,app_report=owner("windows","app-status",windows_owner,{"session":ws,"target_id":app})
        assert code==200 and app_report["health"]=="running" and app_report["current"]["version"]=="0.1.0-test" and len(app_report["candidates"])==2
        code,db_report=owner("windows","db-status",windows_owner,{"session":ws,"target_id":db})
        assert code==200 and db_report["fixture"] is True and db_report["engine"]=="sqlite" and db_report["source"]["schema_version"]==1 and db_report["source"]["integrity"]=="verified"
        assert owner("windows","app-status",windows_owner,{"session":ws,"target_id":db})[0]==403
        assert owner("android","db-status",android_owner,{"session":ws,"target_id":db})[0]==403
        print("Actual owner scoped OS-visible host diagnostics and registered test application/database resource views passed; no real host change and no claim of physical ARM.")

        code,report=owner("windows","summary-status",windows_owner,{"session":ws})
        assert code==200 and report["status"]=="ready" and report["reference_aligned"] is True,report
        staff=report["providers"]["LFC-Staff-System"]["data"];reg=report["providers"]["LFC-Reg-System"]["data"]
        assert staff["program_published"]==1 and staff["shift_count"]==1 and staff["shift_assignments"]==1 and staff["volunteer_pending"]==1 and reg["confirmed_orders"]==2 and reg["checked_in"]==1
        assert reg["finance"]["captured_minor"]==2000 and reg["finance"]["reconciled"] is True
        code,status=owner("windows","update-status",windows_owner,{"session":ws})
        assert code==200 and status["update"]["host_platform"]=="linux-armv7-cpython313"
        journal=status["update"]
        assert journal["status"]=="available" and journal["journal_result"]=="activated" and journal["current"]["release_id"]==release_id and journal["live_health_verified"] is False
        assert journal["current"]["components"]["owner-service"]=="0.1.0-dev.15"
        assert owner("android","update-status",android_owner,{"session":ws})[0]==403
        assert owner("windows","session-close",windows_owner,{"session":ws})[0]==200
        # Fresh proof is issued by the protected physical-local marker, never via API.
        marker=owner_proofs/"refresh-android";marker.touch(mode=0o600)
        deadline=monotonic()+6
        path=owner_proofs/"android-test-proof.txt"
        while path.read_text()==android_owner and monotonic()<deadline:sleep(.1)
        assert path.read_text()!=android_owner and not marker.exists()
        assert owner("android","enroll",android_owner)[0]==403
        subprocess.run(["java","-cp",str(owner_jar),"lfc.owner.android.PortableMain",origin("android-owner"),str(ca),state["org"],state["event"],state["android_owner_device"],str(path),"workflow"],check=True,timeout=50)
        print("Owner shared Staff/Reg summary reflects two actual distinct paid synthetic orders and one check-in; actual signed diagnostic ARM313 journal exposed by scoped owner route, not live health; native owner workflow and local proof renewal passed.")
    print(json.dumps({"status":"shared-native-fixture-loopback-passed","release_id":release_id,"lanes":sorted(ports),"actual_lan":False,"owner_control":True,"updater_status":True},indent=2))


def verify_runtime_offer_profiles(output,fp,update,jar,owner_jar):
    if update is None:return
    from time import time
    now=int(time())
    for audience,candidate in (("attendee-staff-android",jar),("owner-android",owner_jar)):
        with tempfile.TemporaryDirectory(prefix="lfc-v2-client-profile-") as temp:
            classes=Path(temp)
            subprocess.run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-source","8","-target","8","-Xlint:all,-options","-Werror",
                "-cp",str(candidate.absolute()),"-d",str(classes),str(Path(__file__).with_name("OfferProfileProbe.java"))],check=True,timeout=30)
            subprocess.run(["java","-cp",str(candidate.absolute())+os.pathsep+str(classes),"lfc.bench.OfferProfileProbe",
                str(output/(audience+".json")),audience,fp,str(now),update["update_manifest_sha256"],update["update_release_id"],
                str(update["update_sequence"]),str(update["port_update"])],check=True,timeout=15)
