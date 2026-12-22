"""Development-only actual portable native/legacy audience integration."""
from hashlib import sha256
from pathlib import Path
from http.client import HTTPSConnection
import json,subprocess,tempfile,os
from lfc_foundation.security import TlsClientPolicy
from lfc_foundation.values import encode_canonical

ANDROID15_JAR="1218a9be96e7c4f8b9ffe666591bafbaa37117db5bd98ec6b8051bf54e3963b1"

def self_test(state,root,ca,ports,jar,release_id):
    if jar is None or sha256(jar.read_bytes()).hexdigest()!=ANDROID15_JAR:raise ValueError("Exact Android15 portable test candidate required.")
    jar=jar.absolute()
    with tempfile.TemporaryDirectory(prefix="lfc-unified-client-") as temp:
        classes=Path(temp)
        subprocess.run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-source","8","-target","8","-Xlint:all,-options","-Werror","-cp",str(jar),"-d",str(classes),str(Path(__file__).with_name("UnifiedBenchTest.java"))],check=True,timeout=40)
        origin=lambda lane:f"https://127.0.0.1:{ports[lane]}"
        proofs=root/"proofs"
        subprocess.run(["java","-cp",str(jar)+os.pathsep+str(classes),"lfc.bench.UnifiedBenchTest",*[origin(lane) for lane in ("android-attendee","android-staff","android-offline","staff-public","website-public")],
                        state["org"],state["event"],str(ca),*[str(proofs/(name+".txt")) for name in ("android-attendee","android-staff","android-reg-staff","windows-staff")],state["android_device"]],check=True,timeout=50)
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
        assert request("windows-logistics",scope+"/logistics/dashboard","GET",proof("windows-staff"))[0]==200
        path=scope+"/offline-console/"+state["windows_device"]+"/enroll"
        assert request("windows-offline",path,"POST",proof("windows-staff"),proof("windows-reg-staff"),{})[0]==200
        assert request("windows-offline",path.replace(state["windows_device"],state["android_device"]),"POST",proof("windows-staff"),proof("windows-reg-staff"),{})[0]==404
    print(json.dumps({"status":"shared-native-fixture-loopback-passed","release_id":release_id,"lanes":sorted(ports),"actual_lan":False,"owner_control":False},indent=2))
