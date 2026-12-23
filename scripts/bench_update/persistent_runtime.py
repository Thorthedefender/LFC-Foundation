"""Reopen only an explicitly initialized isolated diagnostic bench runtime."""
from hashlib import sha256
from pathlib import Path
import os
import json
import subprocess
from time import monotonic
import sqlite3
from contextlib import closing
import stat
import sys

from lfc_foundation.ecosystem.bench import DiagnosticBenchRuntime,SERVICES
from lfc_foundation.ecosystem.engine import protected_dir,write_new,sync_dir
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST,ReleaseError
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.security import SecretValue
from lfc_foundation.recovery.health import verify_connection
from lfc_foundation.values import encode_canonical,decode_canonical

from .readiness import (STARTUP_SECONDS,DOCTOR_SECONDS,HEALTH_SECONDS,
    read_startup,verify_endpoint,bounded_health,fixed_openers)

CONFIG=b'{"schema_version":1,"profile":"test","log_level":"INFO"}'


def private_read(root,name,size):
    path=root/name
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
        raise ReleaseError("Private synthetic runtime file required")
    return read_artifact(root,name,size)


class PersistentDiagnosticRuntime(DiagnosticBenchRuntime):
    """A stable explicitly test-owned directory; no existing unmarked data.

    The baseline is independently verified by the caller before initialization.
    Reopen checks its immutable identity and never migrates/reset existing stores.
    """
    def __init__(self,root,cert,key,baseline,host_binding,*,allow_fresh=True,expected_baseline_sha256=None):
        baseline=Path(baseline).absolute()
        digest=sha256(read_artifact(baseline,"manifest.json",MAX_MANIFEST)).hexdigest()
        if expected_baseline_sha256 is not None and digest!=expected_baseline_sha256:
            raise ReleaseError("Independent synthetic baseline digest mismatch")
        root=Path(root).absolute()
        if type(allow_fresh) is not bool:
            raise ReleaseError("Explicit synthetic initialization policy required")
        if allow_fresh:
            root=protected_dir(root)
        else:
            # Selected/reopened generations are never recreated. A missing,
            # empty or substituted root must fail before any write.
            from .operator_status import _root
            root=_root(root)
            if not any(root.iterdir()):
                raise ReleaseError("Existing synthetic runtime required")
        if type(host_binding) is not str or len(host_binding)!=64 or any(c not in "0123456789abcdef" for c in host_binding):
            raise ReleaseError("Exact local host binding required")
        self.host_binding=host_binding
        marker={"schema_version":1,"profile":"test","bootstrap_manifest_sha256":digest,"host_binding_sha256":host_binding}
        self.bootstrap_digest=digest
        self.last_readiness_failure=None
        self.fresh=not any(root.iterdir())
        if self.fresh:
            if not allow_fresh:
                raise ReleaseError("Existing synthetic runtime required")
            super().__init__(root,cert,key)
            self.http,self.https=fixed_openers(self.cert)
            # Marker is published only after all fresh migrations succeed.
            return
        stored=decode_canonical(private_read(root,"runtime-marker.json",2048))
        if (type(stored) is not dict or set(stored)!=set(marker)|{"schemas"} or
                any(stored.get(k)!=v for k,v in marker.items())):
            raise ReleaseError("Unexpected existing synthetic runtime identity")
        schemas=stored["schemas"]
        if type(schemas) is not dict or set(schemas)!={store for _,_,store in SERVICES.values() if store}:
            raise ReleaseError("Missing exact existing synthetic schemas")
        if private_read(root,"test-config.json",1024)!=CONFIG:
            raise ReleaseError("Unexpected existing synthetic diagnostic configuration")
        raw=private_read(root,"backup-key.bin",32)
        if len(raw)!=32:raise ReleaseError("Synthetic backup key unavailable")
        self.root=root
        if allow_fresh:
            self.backups=protected_dir(root/"backups")
        else:
            self.backups=_root(root/"backups")
        self.cert,self.key=Path(cert).absolute(),Path(key).absolute()
        self.config=root/"test-config.json"
        self.secret=SecretValue(raw)
        self.processes={}
        self.initial_versions={lane:self._row(baseline,lane)["version"] for lane,(_,_,store) in SERVICES.items() if store}
        self.http,self.https=fixed_openers(self.cert)
        self._verify_runtime(baseline)
        for _,(owner,_,store) in SERVICES.items():
            if store is not None:
                # Check exact existing owned store; never create a missing one.
                directory=root/store
                db=directory/(store+".sqlite3")
                if not directory.is_dir() or directory.is_symlink() or not db.is_file() or db.is_symlink():
                    raise ReleaseError("Existing synthetic store missing")
                d=directory.lstat();info=db.lstat()
                if (not stat.S_ISDIR(d.st_mode) or d.st_uid!=os.geteuid() or d.st_mode&0o077 or
                        not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_size<100):
                    raise ReleaseError("Existing synthetic database permissions or size mismatch")
                try:
                    with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro",uri=True)) as conn:
                        conn.execute("PRAGMA query_only=ON");conn.execute("PRAGMA trusted_schema=OFF")
                        verify_connection(conn,owner,schemas[store])
                except (sqlite3.Error,ValueError):raise ReleaseError("Existing synthetic database identity or schema mismatch") from None
    def _args(self,release,lane):
        original=super()._args(release,lane)
        launcher=Path(__file__).with_name("diagnostic_child.py").absolute()
        return [sys.executable,"-E",str(launcher),str(os.getpid()),*original[1:]]

    def activate(self,release):
        """Exact local diagnostics with bounded complete-line startup readiness."""
        self.last_readiness_failure=None
        self._verify_runtime(release)
        self.stop()
        try:
            for lane,(owner,_,store) in SERVICES.items():
                row=self._row(release,lane)
                foundation=self._row(release,self._foundation_lane(release,lane))["version"]
                args=self._args(release,lane)
                self.last_readiness_failure=lane+"-doctor-denied"
                doctor=subprocess.run([*args,"doctor"],cwd=self.root,capture_output=True,
                    text=True,check=True,timeout=DOCTOR_SECONDS)
                status=json.loads(doctor.stdout)
                if (type(status) is not dict or status.get("ready") is not True or
                    (status.get("service"),status.get("version"),status.get("foundation_version"))!=(owner,row["version"],foundation)):
                    raise ReleaseError("Diagnostic service or schema readiness mismatch")
                tls=lane in ("website-service","owner-service")
                if lane=="website-service":args+=["--cert",str(self.cert),"--key",str(self.key)]
                if lane=="owner-service":args+=["--test-tls-cert",str(self.cert),"--test-tls-key",str(self.key)]
                self.last_readiness_failure=lane+"-startup-denied"
                process=subprocess.Popen([*args,"serve"],cwd=self.root,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
                self.processes[lane]=(process,None)
                port=read_startup(process,deadline=monotonic()+STARTUP_SECONDS)
                self.processes[lane]=(process,("https" if tls else "http")+"://127.0.0.1:"+str(port))
            if not self.health(release):raise ReleaseError("Bounded diagnostic health failed")
            self.last_readiness_failure=None
        except Exception:
            self.stop()
            raise

    def health(self,release):
        if release is None:return not self.processes
        def probe(deadline):
            if set(self.processes)!=set(SERVICES):raise ReleaseError("Missing diagnostic service")
            for lane,(process,url) in self.processes.items():
                self.last_readiness_failure=lane+"-process-denied"
                if process.poll() is not None or url is None:raise ReleaseError("Diagnostic process unavailable")
                owner,_,_=SERVICES[lane]
                expected=(owner,self._row(release,lane)["version"],self._row(release,self._foundation_lane(release,lane))["version"])
                opener=self.https if url.startswith("https:") else self.http
                for route in ("/healthz","/readyz"):
                    self.last_readiness_failure=lane+"-endpoint-denied"
                    remaining=deadline-monotonic()
                    if remaining<=0:raise ReleaseError("Diagnostic readiness deadline")
                    verify_endpoint(opener,url+route,expected,min(3,remaining))
        self.last_readiness_failure=None
        result=bounded_health(probe,seconds=HEALTH_SECONDS)
        if result:self.last_readiness_failure=None
        return result

    def setup_fresh(self,release):
        if not self.fresh:raise ReleaseError("Existing synthetic runtime cannot be initialized again")
        if sha256(read_artifact(Path(release),"manifest.json",MAX_MANIFEST)).hexdigest()!=self.bootstrap_digest:
            raise ReleaseError("Synthetic bootstrap manifest changed")
        super().setup_fresh(release)
        write_new(self.root/"backup-key.bin",self.secret.reveal_bytes())
        marker={"schema_version":1,"profile":"test","bootstrap_manifest_sha256":
            sha256(read_artifact(Path(release),"manifest.json",MAX_MANIFEST)).hexdigest(),
            "host_binding_sha256":self.host_binding,
            "schemas":{store:self._fingerprint(owner,store)[0] for owner,_,store in SERVICES.values() if store}}
        write_new(self.root/"runtime-marker.json",encode_canonical(marker))
        sync_dir(self.root)
        self.fresh=False
