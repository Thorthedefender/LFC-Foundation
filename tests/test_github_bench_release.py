"""Local exact GitHub release metadata/redirect policy and signed cache tests."""
from datetime import datetime,timezone
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
from unittest import TestCase,main
from urllib.error import HTTPError
from email.message import Message
import json,sys,subprocess

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"));sys.path.insert(0,str(ROOT/"scripts"))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lfc_foundation.ecosystem.manifest import LANES,build_release,sign_release,compatibility_evidence,ReleaseError
from lfc_foundation.security import SecretValue
from lfc_foundation.values import format_timestamp,new_id,encode_canonical
from bench_update.github_source import ASSETS,BASE,INDEX,TAG,Asset,SourceError,GitHubReleaseSource,release_index,cdn_location
from bench_update.cache import GitHubBenchCache,CHANNEL

NOW=1800000010
HOST="linux-armv7-cpython313"
def index(assets):
    return {"id":1,"url":BASE+"/1","tag_name":TAG,"draft":False,"assets":[
        {"id":i+1,"url":ASSETS+str(i+1),"name":name,"size":len(raw),"state":"uploaded","digest":"sha256:"+sha256(raw).hexdigest()}
        for i,(name,raw) in enumerate(assets.items())]}

class Source:
    def __init__(self,files):self.files=files;self.downloads=0;self.corrupt=None
    def release(self):
        self.index=index(self.files)
        return release_index(json.dumps(self.index).encode())
    def read(self,asset,limit):
        self.downloads+=1
        row=self.index["assets"][asset.id-1];raw=self.files[row["name"]]
        if self.corrupt==row["name"]:return bytes([raw[0]^1])+raw[1:]
        return raw

def release(root,seq,key,*,host=HOST,expires=NOW+600,website_ver=None,wrong_website_pin=False,fail_worker=False):
    directory=root/(str(seq)+"-"+new_id());directory.mkdir()
    components={}
    for lane,(_,extension,_) in LANES.items():
        name=lane+"."+extension;raw=(lane+str(seq)).encode()
        (directory/name).write_bytes(raw)
        components[lane]={"name":name,"version":f"0.1.0-dev.{seq}","source_commit":"a"*40}
    if website_ver is not None:components["website-service"]["version"]=website_ver
    def row(lane):
        name=components[lane]["name"];raw=(directory/name).read_bytes()
        return {"name":name,"size":len(raw),"sha256":sha256(raw).hexdigest()}
    for lane,module in (("staff-service","staff_system"),("registration-service","reg_system"),("website-service","website"),("owner-service","lfc_owner")):
        common=lane!="website-service" or int(components[lane]["version"].rsplit(".",1)[1])>=21
        if lane=="website-service" and wrong_website_pin:common=not common
        pair=("foundation-core","foundation-shared") if common else ("foundation-legacy-core","foundation-legacy-shared")
        pin={"schema_version":1,"status":"development-only","provider":"LFC-Foundation","consumer":LANES[lane][0],
             "version":components[pair[0]]["version"],"source_commit":components[pair[0]]["source_commit"],"artifacts":[row(name) for name in pair]}
        with ZipFile(directory/components[lane]["name"],"w") as archive:
            archive.writestr(module+"/foundation-pin.json",json.dumps(pin))
            if lane=="owner-service":
                version=components[lane]["version"]
                code="raise SystemExit(1)\n" if fail_worker else ("from pathlib import Path\nimport os,sys,time,json\np=Path(sys.argv[1]);parent=int(sys.argv[2])\n"
                    "while os.getppid()==parent:\n t=p.with_suffix('.new');t.write_text(json.dumps({'version':"+repr(version)+",'monotonic':time.monotonic()}));t.replace(p);time.sleep(.1)\n")
                archive.writestr("__main__.py",code)
    evidence=compatibility_evidence(directory,components,["synthetic verified test transport"])
    stamp=lambda value:format_timestamp(datetime.fromtimestamp(value,timezone.utc))
    manifest=build_release(directory,release_id=new_id(),sequence=seq,channel=CHANNEL,approval_id=new_id(),created_at=stamp(NOW-1),
        expires_at=stamp(expires),host_platform=host,public_key=key.public_key().public_bytes_raw(),compatibility_sha256=sha256(evidence).hexdigest(),components=components)
    out={p.name:p.read_bytes() for p in directory.iterdir()}
    out.update({"manifest.json":manifest,"manifest.ed25519":sign_release(manifest,SecretValue(key.private_bytes_raw()),profile="test"),"compatibility.json":evidence})
    return out

class Response(BytesIO):
    status=200
    def __init__(self,data,content="application/octet-stream"):
        super().__init__(data);self.headers=Message();self.headers["Content-Type"]=content;self.headers["Content-Length"]=str(len(data))

class Tests(TestCase):
    def test_strict_repo_tag_assets(self):
        good=index({"manifest.json":b"{}", "manifest.ed25519":b"x"*64,"compatibility.json":b"{}"})
        self.assertEqual(len(release_index(json.dumps(good).encode())),3)
        for change in ({"draft":True},{"tag_name":"main"},{"url":"https://api.github.com/repos/other/repo/releases/1"},{"id":True}):
            with self.assertRaises(SourceError):release_index(json.dumps({**good,**change}).encode())
        for field,value in (("name","../x"),("url","https://evil.invalid/"),("size",True),("state","new"),("digest","sha256:wrong")):
            alternative=json.loads(json.dumps(good));alternative["assets"][0][field]=value
            with self.assertRaises(SourceError):release_index(json.dumps(alternative).encode())
        alternate=json.loads(json.dumps(good));alternate["assets"].append(alternate["assets"][0])
        with self.assertRaises(SourceError):release_index(json.dumps(alternate).encode())
    def test_cdn_policy_and_actual_request_shape(self):
        allowed="https://release-assets.githubusercontent.com/path?signature=ephemeral"
        self.assertEqual(cdn_location(allowed),allowed)
        for bad in ("http://release-assets.githubusercontent.com/a","https://release-assets.githubusercontent.com.evil.invalid/a",
                    "https://user@release-assets.githubusercontent.com/a","https://release-assets.githubusercontent.com:443/a",
                    "https://127.0.0.1/a","https://release-assets.githubusercontent.com/a#fragment"):
            with self.assertRaises(SourceError):cdn_location(bad)
        source=GitHubReleaseSource();requests=[]
        payload=b"{}";asset=Asset(9,len(payload),"sha256:"+sha256(payload).hexdigest())
        def opened(url,accept):
            requests.append((url,accept))
            if len(requests)==1:
                headers=Message();headers["Location"]=allowed
                raise HTTPError(url,302,"redirect",headers,BytesIO(b""))
            return Response(payload,"application/json")
        source._open=opened
        self.assertEqual(source.read(asset,10),payload)
        self.assertEqual(requests,[(ASSETS+"9","application/octet-stream"),(allowed,"application/octet-stream")])
        source._open=lambda url,accept:Response(b"bad")
        with self.assertRaises(SourceError):source.read(asset,10)
    def test_atomic_signed_cache_replay_tamper_wrong_host(self):
        with TemporaryDirectory() as temp:
            root=Path(temp);key=Ed25519PrivateKey.generate();source=Source(release(root,1,key))
            cache=GitHubBenchCache(root/"cache",source,key.public_key().public_bytes_raw(),HOST,clock=lambda:NOW)
            state,path=cache.poll();self.assertEqual(state,"staged");self.assertEqual(cache.state()["sequence"],1)
            count=source.downloads;self.assertEqual(cache.poll(),("current",path));self.assertEqual(source.downloads,count+2)
            source.files=release(root,2,key);source.corrupt="owner-windows.exe"
            with self.assertRaises(SourceError):cache.poll()
            self.assertEqual(cache.state()["sequence"],1);self.assertEqual(len(list(cache.releases.iterdir())),1)
            source.corrupt=None;state,path2=cache.poll();self.assertEqual(state,"staged");self.assertEqual(cache.state()["sequence"],2)
            for wrong in (release(root,1,key),release(root,2,key),release(root,3,Ed25519PrivateKey.generate()),
                          release(root,3,key,host="linux-x86_64-cpython312"),release(root,3,key,expires=NOW)):
                source.files=wrong
                with self.assertRaises(ReleaseError):cache.poll()
                self.assertEqual(cache.state()["sequence"],2)
            source.files=release(root,3,key,website_ver="0.1.0-dev.21",wrong_website_pin=True)
            with self.assertRaises(ReleaseError):cache.poll()
            self.assertEqual(cache.state()["sequence"],2)
            source.files=release(root,3,key,website_ver="0.1.0-dev.21")
            state,path3=cache.poll();self.assertEqual(state,"staged")
            from lfc_foundation.ecosystem.manifest import parse_release
            manifest=parse_release((path3/"manifest.json").read_bytes())
            website=next(row for row in manifest["artifacts"] if row["id"]=="website-service")
            self.assertEqual(website["dependencies"][0]["id"],"foundation-core")
            legacy=parse_release((path2/"manifest.json").read_bytes())
            self.assertEqual(next(row for row in legacy["artifacts"] if row["id"]=="website-service")["dependencies"][0]["id"],"foundation-legacy-core")
            wrong=next(row for row in manifest["artifacts"] if row["id"]=="foundation-legacy-core")
            website["dependencies"][0]={"id":wrong["id"],"sha256":wrong["sha256"]}
            with self.assertRaises(ReleaseError):parse_release(encode_canonical(manifest))
            (path3/"owner-windows.exe").write_bytes(b"corrupt")
            with self.assertRaises(ReleaseError):cache.poll()
    def test_recovery_report_uses_journaled_candidate_not_newer_stage(self):
        from lfc_foundation.ecosystem.fixture import FixtureRuntime
        from bench_update.activation import activate_cached
        from bench_update.reports import BenchReportLog
        with TemporaryDirectory() as temp:
            root=Path(temp);key=Ed25519PrivateKey.generate();source=Source(release(root,1,key))
            cache=GitHubBenchCache(root/"cache",source,key.public_key().public_bytes_raw(),HOST,clock=lambda:NOW)
            cache.poll();runtime=FixtureRuntime(root/"runtime")
            cert,private=root/"cert.pem",root/"key.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(private),"-out",str(cert),"-days","1",
                "-subj","/CN=cache-recovery","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
            private.chmod(0o600)
            try:
                def activate():return activate_cached(cache,cache.state()["manifest_sha256"],root/"host",runtime,cert,private)
                self.assertEqual(activate()[0],"activated")
                source.files=release(root,2,key);cache.poll()
                original=runtime.activate
                def interrupted(_):raise KeyboardInterrupt
                runtime.activate=interrupted
                try:
                    with self.assertRaises(KeyboardInterrupt):activate()
                finally:runtime.activate=original
                source.files=release(root,3,key);cache.poll()
                status,report=activate()
                self.assertEqual(status,"rollback-verified")
                self.assertEqual(report["current"]["sequence"],1)
                logs=[row for _,_,_,row in BenchReportLog(cache.root/"reports")._records()]
                self.assertEqual(logs[-1]["release"]["sequence"],2)
                self.assertEqual(activate()[0],"activated")
            finally:runtime.stop()

    def test_exact_approval_existing_host_engine_and_rollback(self):
        from lfc_foundation.ecosystem.fixture import FixtureRuntime
        from bench_update.activation import activate_cached
        with TemporaryDirectory() as temp:
            root=Path(temp);key=Ed25519PrivateKey.generate();source=Source(release(root,1,key))
            cache=GitHubBenchCache(root/"cache",source,key.public_key().public_bytes_raw(),HOST,clock=lambda:NOW)
            cache.poll();first=cache.state();runtime=FixtureRuntime(root/"runtime")
            cert,private=root/"cert.pem",root/"key.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(private),"-out",str(cert),"-days","1","-subj","/CN=cache-loopback",
                "-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
            private.chmod(0o600)
            try:
                def activate(digest):return activate_cached(cache,digest,root/"host",runtime,cert,private)
                with self.assertRaises(ReleaseError):activate("0"*64)
                self.assertFalse((root/"host").exists())
                status,report=activate(first["manifest_sha256"]);self.assertEqual(status,"activated");self.assertEqual(report["current"]["sequence"],1)
                self.assertEqual(activate(first["manifest_sha256"])[0],"current")
                source.files=release(root,2,key,fail_worker=True);cache.poll();second=cache.state()
                with self.assertRaises(ReleaseError):activate(first["manifest_sha256"])
                status,report=activate(second["manifest_sha256"]);self.assertEqual(status,"rollback-verified");self.assertEqual(report["current"]["sequence"],1)
                self.assertEqual(activate(second["manifest_sha256"])[0],"replay-denied")
                source.files=release(root,3,key);cache.poll()
                status,report=activate(cache.state()["manifest_sha256"]);self.assertEqual(status,"activated");self.assertEqual(report["current"]["sequence"],3)
                self.assertEqual(runtime.data.read_bytes(),b"synthetic persistent state")
                from bench_update.reports import BenchReportLog
                logs=[row for _,_,_,row in BenchReportLog(cache.root/"reports")._records()]
                rollback=next(row for row in logs if row["result"]=="rollback-verified")
                self.assertEqual(rollback["release"]["sequence"],2)
                self.assertEqual(rollback["recovery"],"known-good-restored")
                self.assertIn("activation-error",[row["result"] for row in logs])
                self.assertEqual(len(logs),7)
            finally:runtime.stop()

if __name__=="__main__":main()
