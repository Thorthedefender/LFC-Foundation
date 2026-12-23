"""Actual packaged diagnostics for isolated x64 (or separately validated ARM) test bench.

Only fresh synthetic store roots, no production topology or protected issuer,
no arbitrary launch commands. Existing schemas are verified, never auto-migrated
during an update. Domain integration remains the independently tested TLS fixture.
"""
from datetime import datetime,timezone
from hashlib import sha256
from pathlib import Path
import json,os,select,ssl,subprocess,sys,urllib.request
from time import time

from ..data import LocalStore,StoreConfig
from ..recovery.backup import BackupContext,encrypt_snapshot,restore_snapshot,write_encrypted
from ..recovery.health import schema_digest
from ..security import SecretValue
from ..values import encode_canonical,format_timestamp,new_id
from ..release.artifacts import read_artifact,ReleaseError
from .engine import TestHostRuntime,protected_dir,write_new
from .manifest import parse_release,MAX_MANIFEST
from .compatibility import verify_service_runtime_pins

SERVICES={
    "staff-service":("LFC-Staff-System","foundation-core","staff"),
    "registration-service":("LFC-Reg-System","foundation-core","reg"),
    "website-service":("LFC-Website",None,"website"),
    "owner-service":("LFC-Thor-Master-Control-Panel","foundation-core",None)
}


class DiagnosticBenchRuntime(TestHostRuntime):
    def __init__(self,root,cert,key):
        self.root=protected_dir(Path(root).absolute());self.backups=protected_dir(self.root/"backups")
        self.cert,self.key=Path(cert).absolute(),Path(key).absolute()
        self.config=self.root/"test-config.json"
        write_new(self.config,b'{"schema_version":1,"profile":"test","log_level":"INFO"}')
        self.secret=SecretValue(os.urandom(32));self.processes={};self.initial_versions={}
        self.http=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.https=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(self.cert))))

    @staticmethod
    def _row(release,lane):
        meta=parse_release(read_artifact(Path(release),"manifest.json",MAX_MANIFEST))
        return next(r for r in meta["artifacts"] if r["id"]==lane)

    @classmethod
    def _foundation_lane(cls,release,lane):
        row=cls._row(release,lane)
        matches=[d["id"] for d in row["dependencies"] if d["id"] in ("foundation-core","foundation-legacy-core")]
        if len(matches)!=1:raise ReleaseError("Unambiguous signed service runtime required.")
        return matches[0]

    @staticmethod
    def _verify_runtime(release):
        data=parse_release(read_artifact(Path(release),"manifest.json",MAX_MANIFEST))
        verify_service_runtime_pins(release,data)

    def _args(self,release,lane):
        row=self._row(release,lane);_,_,store=SERVICES[lane]
        args=[sys.executable,str(release/row["name"]),"--foundation-candidate",str(release),"--config",str(self.config)]
        if store:args+=["--store-root",str(self.root/store)]
        return args

    def setup_fresh(self,release):
        """Explicit initial migration of empty test-owned stores only."""
        self._verify_runtime(release)
        for lane,(_,_,store) in SERVICES.items():
            if store is None:continue
            path=self.root/store
            if path.exists():raise ReleaseError("Never migrate existing store automatically.")
            subprocess.run([*self._args(release,lane),"migrate"],cwd=self.root,capture_output=True,check=True,timeout=20)
            self.initial_versions[lane]=self._row(release,lane)["version"]

    def _fingerprint(self,owner,store):
        with LocalStore(StoreConfig(self.root/store,owner,"test")) as db:
            schema=schema_digest(db.connection)
            raw=db.connection.serialize()
            if len(raw)>16*1024*1024:raise ReleaseError("Bench fixture size exceeded.")
            return schema,sha256(raw).hexdigest()

    def _state(self):
        return sha256(encode_canonical({store:list(self._fingerprint(owner,store)) for owner,_,store in SERVICES.values() if store})).hexdigest()

    def prepare(self,current):
        before=self._state()
        for lane,(owner,_,store) in SERVICES.items():
            if store is None:continue
            with LocalStore(StoreConfig(self.root/store,owner,"test")) as db:
                schema=schema_digest(db.connection)
                version=self._row(current,lane)["version"] if current else self.initial_versions[lane]
                context=BackupContext(owner,new_id(),format_timestamp(datetime.fromtimestamp(int(time()),timezone.utc)),version,schema)
                payload=encrypt_snapshot(db,context,self.secret)
                write_encrypted(self.backups/(context.snapshot_id+".lfcb"),payload)
                report=restore_snapshot(payload,context,self.secret,self.backups/("verified-"+context.snapshot_id))
                if not report["ready"] or report["promotion"]:raise ReleaseError("Fixture backup restore failed.")
        if before!=self._state():raise ReleaseError("Backup changed source state.")
        return before

    def continuity(self,expected):
        return self._state()==expected

    def activate(self,release):
        self._verify_runtime(release)
        self.stop()
        try:
            for lane,(owner,foundation_lane,store) in SERVICES.items():
                row=self._row(release,lane);foundation=self._row(release,self._foundation_lane(release,lane))["version"]
                doctor=subprocess.run([*self._args(release,lane),"doctor"],cwd=self.root,capture_output=True,text=True,check=True,timeout=20)
                status=json.loads(doctor.stdout)
                if not status["ready"] or (status["service"],status["version"],status["foundation_version"])!=(owner,row["version"],foundation):
                    raise ReleaseError("Service or schema readiness failed.")
                args=self._args(release,lane);tls=lane in ("website-service","owner-service")
                if lane=="website-service":args+=["--cert",str(self.cert),"--key",str(self.key)]
                if lane=="owner-service":args+=["--test-tls-cert",str(self.cert),"--test-tls-key",str(self.key)]
                proc=subprocess.Popen([*args,"serve"],cwd=self.root,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
                self.processes[lane]=(proc,None)
                if not select.select([proc.stdout],[],[],8)[0]:raise ReleaseError("Service startup deadline.")
                info=json.loads(proc.stdout.readline())
                if info["host"]!="127.0.0.1" or type(info["port"]) is not int or not 1<=info["port"]<=65535:raise ReleaseError("Non-loopback diagnostic endpoint.")
                self.processes[lane]=(proc,("https" if tls else "http")+"://127.0.0.1:"+str(info["port"]))
            if not self.health(release):raise ReleaseError("Actual diagnostic health failed.")
        except Exception:self.stop();raise

    def health(self,release):
        if release is None:return not self.processes
        try:
            if set(self.processes)!=set(SERVICES):return False
            for lane,(process,url) in self.processes.items():
                if process.poll() is not None or url is None:return False
                owner,foundation_lane,_=SERVICES[lane];version=self._row(release,lane)["version"];foundation=self._row(release,self._foundation_lane(release,lane))["version"]
                for path in ("/healthz","/readyz"):
                    opener=self.https if url.startswith("https:") else self.http
                    with opener.open(url+path,timeout=3) as response:
                        data=json.loads(response.read(65536))
                        if response.status!=200 or not data["ready"] or (data["service"],data["version"],data["foundation_version"])!=(owner,version,foundation):return False
            return True
        except Exception:return False

    def stop(self):
        for process,_ in reversed(tuple(self.processes.values())):
            if process.poll() is None:
                process.terminate()
                try:process.wait(timeout=3)
                except subprocess.TimeoutExpired:process.kill();process.wait(timeout=3)
            if process.stdout:process.stdout.close()
        self.processes.clear()

    def report(self):
        result={}
        for lane,(proc,_) in self.processes.items():
            rss=None
            try:
                for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines():
                    if line.startswith("VmRSS:"):rss=int(line.split()[1]);break
            except OSError:pass
            result[lane]={"healthy_process":proc.poll() is None,"rss_kib":rss}
        return result
