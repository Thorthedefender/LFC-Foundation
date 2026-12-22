"""Development-only actual portable native/legacy audience integration."""
from hashlib import sha256
from pathlib import Path
from http.client import HTTPSConnection
import json,subprocess,tempfile,os
from base64 import b64encode
from time import monotonic,sleep
from lfc_foundation.security import TlsClientPolicy
from lfc_foundation.values import encode_canonical

ANDROID18_JAR="c3a0db78f2785360e8a0b5807c71b48ae30bb7af4ca195062e6d9ad2bb22a8c5"
OWNER9_JAR="e245c0f6d93448145ff2d18dc4ca5ffa9bc9f9fdceaba4bcc93840394a177438"

def self_test(state,root,ca,ports,jar,owner_jar,owner_proofs,release_id):
    if jar is None or sha256(jar.read_bytes()).hexdigest()!=ANDROID18_JAR:raise ValueError("Exact Android18 portable test candidate required.")
    jar=jar.absolute()
    if owner_jar is None or sha256(owner_jar.read_bytes()).hexdigest()!=OWNER9_JAR:raise ValueError("Exact owner Android9 portable test candidate required.")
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
        for read in ("program-admin","vendor-admin"):
            assert request("android-staff",android_scope+"/console/"+read,"POST",proof("windows-staff"),body={})[0]!=200
            assert request("android-staff",android_scope+"/console/"+read,"POST",proof("android-staff"),proof("android-reg-staff"),{})[0]==400
        assert request("android-staff",android_scope+"/console/vendor-review","POST",proof("android-staff"),body={})[0]==404
        assert request("windows-logistics",scope+"/logistics/dashboard","GET",proof("windows-staff"))[0]==200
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
        code,report=owner("windows","summary-status",windows_owner,{"session":ws})
        assert code==200 and report["status"]=="ready" and report["reference_aligned"] is True,report
        staff=report["providers"]["LFC-Staff-System"]["data"];reg=report["providers"]["LFC-Reg-System"]["data"]
        assert staff["program_published"]==1 and reg["confirmed_orders"]==1 and reg["checked_in"]==1
        assert reg["finance"]["captured_minor"]==1000 and reg["finance"]["reconciled"] is True
        code,status=owner("windows","update-status",windows_owner,{"session":ws})
        assert code==200 and status["update"]["host_platform"]=="linux-armv7-cpython313"
        journal=status["update"]
        assert journal["status"]=="available" and journal["journal_result"]=="activated" and journal["current"]["release_id"]==release_id and journal["live_health_verified"] is False
        assert journal["current"]["components"]["owner-service"]=="0.1.0-dev.13"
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
        print("Owner shared Staff/Reg summary reflects actual paid synthetic order and check-in; actual signed diagnostic ARM313 journal exposed by scoped owner route, not live health; native owner workflow and local proof renewal passed.")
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
