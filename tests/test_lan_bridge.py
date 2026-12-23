"""Actual TLS loopback bridge test; no private network listening during local CI."""
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from http.server import HTTPServer,BaseHTTPRequestHandler
from http.client import HTTPSConnection
from unittest import TestCase
import subprocess
from lfc_foundation.config import Config
from lfc_foundation.ecosystem.lan_bridge import BenchBinding,NativeBenchBridge,private_ipv4
from lfc_foundation.ecosystem.lan_routes import BenchLane,LANES
from lfc_foundation.security import TlsServerPolicy,TlsClientPolicy
from lfc_foundation.values import new_id

class TestNativeBenchBridge(TestCase):
    def test_scope_and_binding_rules(self):
        for address in ("192.168.1.5","10.0.0.1","172.31.12.99"):self.assertEqual(private_ipv4(address),address)
        for address in ("0.0.0.0","127.0.0.1","8.8.8.8","169.254.1.2","192.168.001.1","localhost","::1","172.32.0.1"):
            with self.assertRaises(ValueError):private_ipv4(address)
        for args in (("0.0.0.0",("192.168.1.2",),100),("192.168.1.1",("8.8.8.8",),100),("192.168.1.1",("192.168.1.2",),1801)):
            with self.assertRaises(ValueError):BenchBinding(*args)
        org,event,device=new_id(),new_id(),new_id()
        lane=BenchLane("android-staff",org,event)
        scope=f"/v1/orgs/{org}/events/{event}"
        self.assertIsNotNone(lane.route("POST","/android-staff"+scope+"/console/shifts"))
        for read in ("program-admin","vendor-admin","operations-dashboard","task-advance"):
            self.assertEqual(lane.route("POST","/android-staff"+scope+"/console/"+read).proof,"single")
            self.assertIsNone(lane.route("GET","/android-staff"+scope+"/console/"+read))
        for forbidden in ("room-create","vendor-review","directory","incident-queue","task-create","equipment-checkout","announcement-publish"):
            self.assertIsNone(lane.route("POST","/android-staff"+scope+"/console/"+forbidden))
        for path in ("/staff"+scope+"/console/shifts","/android-staff"+scope+"/console/finance","/android-staff"+scope+"/console/shifts?token=bad",f"/android-staff/v1/orgs/{new_id()}/events/{event}/console/shifts"):
            self.assertIsNone(lane.route("POST",path))
        windows=BenchLane("windows-staff",org,event)
        for hr in ("hr-roster","hr-personnel-label","hr-shift-review","hr-identity-roster","hr-invite-request","hr-invite-approve","hr-invite-issue","hr-offboard","hr-attendance-roster","hr-attendance-transition","hr-department-roster","hr-department-preview","hr-department-confirm","hr-role-roster","hr-role-preview","hr-role-request","hr-role-review","hr-role-approve","hr-role-commit"):
            self.assertEqual(windows.route("POST","/staff"+scope+"/console/"+hr).proof,"single")
            self.assertIsNone(windows.route("GET","/staff"+scope+"/console/"+hr))
            self.assertIsNone(lane.route("POST","/android-staff"+scope+"/console/"+hr))
            self.assertIsNone(windows.route("POST","/staff"+scope.replace(event,new_id())+"/console/"+hr))
        self.assertIsNone(windows.route("POST","/staff"+scope+"/console/hr-anything"))
        logistics=BenchLane("windows-logistics",org,event)
        self.assertEqual(logistics.route("GET","/staff"+scope+"/logistics/dashboard").proof,"single")
        self.assertIsNone(logistics.route("POST","/staff"+scope+"/logistics/dashboard"))
        self.assertIsNotNone(logistics.route("POST","/staff"+scope+"/logistics/item-create"))
        owner=BenchLane("android-owner",org,event,device)
        good=f"/owner/v1/android/orgs/{org}/events/{event}/devices/{device}/targets-list"
        self.assertIsNotNone(owner.route("POST",good));self.assertIsNone(owner.route("POST",good.replace("/android/","/windows/")))
        self.assertIsNone(owner.route("POST",good.replace(device,new_id())))
        off=BenchLane("windows-offline",org,event,device)
        self.assertEqual(off.route("POST","/staff"+scope+f"/offline-console/{device}/sync").proof,"paired")

    def test_department_and_role_routes_are_exact_and_windows_only(self):
        org,event,device=new_id(),new_id(),new_id()
        scope=f"/v1/orgs/{org}/events/{event}"
        windows=BenchLane("windows-staff",org,event)
        for name in ("hr-department-roster","hr-department-preview","hr-department-confirm","hr-role-roster","hr-role-preview","hr-role-request","hr-role-review","hr-role-approve","hr-role-commit"):
            path="/staff"+scope+"/console/"+name
            route=windows.route("POST",path)
            self.assertEqual((route.proof,route.content_type,route.response_limit),("single","application/json",262144))
            for method in ("GET","PUT","PATCH","DELETE"):
                self.assertIsNone(windows.route(method,path))
            for invalid in (path+"/",path+"?extra=true",path+"-unknown",path.replace(org,new_id()),path.replace(event,new_id())):
                self.assertIsNone(windows.route("POST",invalid))
            for lane in LANES-{"windows-staff"}:
                other=BenchLane(lane,org,event,device if lane.endswith(("-owner","-offline")) else None)
                prefixes=("/staff"+scope+"/console/","/android-staff"+scope+"/console/",
                          "/android-attendee"+scope+"/registration/","/staff"+scope+"/logistics/",
                          "/staff"+scope+f"/offline-console/{device}/",
                          "/android-staff"+scope+f"/offline-console/{device}/",
                          f"/owner/v1/windows/orgs/{org}/events/{event}/devices/{device}/",
                          f"/owner/v1/android/orgs/{org}/events/{event}/devices/{device}/")
                for prefix in prefixes:
                    self.assertIsNone(other.route("POST",prefix+name))

    def test_actual_tls_fixed_forward_and_denials(self):
        with TemporaryDirectory(prefix="lfc-lan-bridge-") as tmp:
            root=Path(tmp);cert=root/"cert.pem";key=root/"key.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=lfc-test","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
            key.chmod(0o600);tls=TlsServerPolicy(cert,key);client=TlsClientPolicy(ca_file=cert)
            seen=[];mode=["normal"]
            class Provider(BaseHTTPRequestHandler):
                def log_message(self,*args):pass
                def do_POST(self):
                    raw=self.rfile.read(int(self.headers["Content-Length"]))
                    seen.append((self.path,raw,self.headers.get("Authorization"),self.headers.get("X-LFC-Reg-Proof")))
                    data=b'{"ok":true}'
                    self.send_response(302 if mode[0]=="redirect" else 200)
                    self.send_header("Content-Type","application/json")
                    self.send_header("Content-Length",str(len(data)))
                    if mode[0]=="redirect":self.send_header("Location","https://example.invalid/")
                    self.end_headers();self.wfile.write(data)
            org,event=new_id(),new_id();lane=BenchLane("android-staff",org,event)
            with HTTPServer(("127.0.0.1",0),Provider) as source:
                source.socket=tls.context().wrap_socket(source.socket,server_side=True)
                t=Thread(target=source.serve_forever,daemon=True);t.start()
                try:
                    binding=BenchBinding("127.0.0.1",("127.0.0.1",),60,loopback_probe=True)
                    with NativeBenchBridge(Config(profile="test"),binding=binding,lane=lane,upstream_port=source.server_port,upstream_tls=client,client_tls=tls) as bridge:
                        b=Thread(target=bridge.serve_forever,daemon=True);b.start()
                        path=f"/android-staff/v1/orgs/{org}/events/{event}/console/desk"
                        headers={"Authorization":"Bearer synthetic","X-LFC-Reg-Proof":"synthetic-reg","Content-Type":"application/json"}
                        def call(route=path,values=headers):
                            conn=HTTPSConnection("127.0.0.1",bridge.server_port,context=client.context(),timeout=4)
                            try:
                                conn.request("POST",route,b"{}",values);r=conn.getresponse();return r.status,r.read()
                            finally:conn.close()
                        try:
                            self.assertEqual(call(),(200,b'{"ok":true}'))
                            self.assertEqual(seen,[(path,b"{}","Bearer synthetic","synthetic-reg")])
                            self.assertEqual(call(route=path.replace("/android-staff/","/staff/"))[0],404)
                            self.assertEqual(call(values={"Content-Type":"application/json"})[0],400)
                            self.assertEqual(call(values=headers|{"Cookie":"must-not-forward"})[0],400)
                            self.assertEqual(call(values=headers|{"Host":"example.invalid"})[0],400)
                            self.assertEqual(len(seen),1)
                            read_path=path.replace("/desk","/program-admin")
                            self.assertEqual(call(route=read_path,values=headers)[0],400)
                            self.assertEqual(call(route=read_path,values={"Authorization":"Bearer synthetic","Content-Type":"application/json"})[0],200)
                            self.assertEqual(seen[-1],(read_path,b"{}","Bearer synthetic",None))
                            self.assertEqual(len(seen),2)
                            for command in ("hr-department-roster","hr-department-preview","hr-department-confirm","hr-role-roster","hr-role-preview","hr-role-request","hr-role-review","hr-role-approve","hr-role-commit"):
                                single={"Authorization":"Bearer synthetic","Content-Type":"application/json"}
                                self.assertEqual(call(route=path.replace("/desk","/"+command),values=single)[0],404)
                            self.assertEqual(len(seen),2)
                            mode[0]="redirect";self.assertEqual(call()[0],502);self.assertEqual(len(seen),3)
                            bridge.expires=0
                            with self.assertRaises(OSError):call()
                            self.assertEqual(len(seen),3)
                        finally:bridge.shutdown();b.join(3)
                    mode[0]="normal"
                    seen.clear()
                    with NativeBenchBridge(Config(profile="test"),binding=binding,lane=BenchLane("windows-staff",org,event),upstream_port=source.server_port,upstream_tls=client,client_tls=tls) as bridge:
                        b=Thread(target=bridge.serve_forever,daemon=True);b.start()
                        try:
                            for command in ("hr-department-roster","hr-department-preview","hr-department-confirm","hr-role-roster","hr-role-preview","hr-role-request","hr-role-review","hr-role-approve","hr-role-commit"):
                                path=f"/staff/v1/orgs/{org}/events/{event}/console/{command}"
                                single={"Authorization":"Bearer synthetic","Content-Type":"application/json"}
                                self.assertEqual(call(route=path,values=single)[0],200)
                                self.assertEqual(seen[-1],(path,b"{}","Bearer synthetic",None))
                                self.assertEqual(call(route=path,values=headers)[0],400)
                                self.assertEqual(call(route=path,values={"Content-Type":"application/json"})[0],400)
                                self.assertEqual(call(route=path+"-unknown",values=single)[0],404)
                                self.assertEqual(call(route=path.replace("/staff/","/android-staff/"),values=single)[0],404)
                            self.assertEqual(len(seen),9)
                        finally:bridge.shutdown();b.join(3)
                finally:source.shutdown();t.join(3)
