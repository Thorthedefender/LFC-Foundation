"""Private, atomic, verified GitHub bench-release cache. Never activates code."""
from hashlib import sha256
from pathlib import Path
from time import time
import fcntl,os,re,stat,tempfile,shutil
from lfc_foundation.values import encode_canonical,decode_canonical
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.ecosystem.manifest import verify_release,verify_compatibility,verify_artifacts,MAX_MANIFEST,MAX_SIZE,HOSTS,ReleaseError
from lfc_foundation.ecosystem.engine import protected_dir,write_new,sync_dir
from lfc_foundation.ecosystem.compatibility import verify_service_runtime_pins
from .github_source import Asset,SourceError

CHANNEL="bench-fixture-test"
RELEASE_DIR=re.compile(r"r-[0-9]{10}-[a-f0-9-]{36}")

class GitHubBenchCache:
    def __init__(self,root,source,public_key,host,*,clock=time):
        if host not in HOSTS or type(public_key) is not bytes or len(public_key)!=32:raise ValueError("Exact host and independent trust required.")
        from .tower_source import validate_cache_source
        validate_cache_source(root,source,host)
        self.root=protected_dir(Path(root).absolute());self.releases=protected_dir(self.root/"releases")
        self.source,self.key,self.host,self.clock=source,public_key,host,clock
    def _verified(self,path,*,known_good=False):
        data=verify_release(read_artifact(path,"manifest.json",MAX_MANIFEST),read_artifact(path,"manifest.ed25519",64),self.key,
            channel=CHANNEL,host_platform=self.host,clock=self.clock,known_good=known_good)
        verify_compatibility(read_artifact(path,"compatibility.json",MAX_MANIFEST),data);verify_artifacts(path,data);verify_service_runtime_pins(path,data)
        return data
    @staticmethod
    def _name(data):return f"r-{data['sequence']:010d}-{data['release_id']}"
    def state(self):
        path=self.root/"state.json"
        if not path.exists() and not path.is_symlink():return None
        row=decode_canonical(read_artifact(self.root,"state.json",4096))
        if (type(row) is not dict or set(row)!={"release","sequence","manifest_sha256"}
            or type(row["release"]) is not str or not RELEASE_DIR.fullmatch(row["release"]) or type(row["sequence"]) is not int
            or not 1<=row["sequence"]<=2147483647 or type(row["manifest_sha256"]) is not str or not re.fullmatch(r"[a-f0-9]{64}",row["manifest_sha256"])):
            raise ReleaseError("Invalid staged release journal.")
        candidate=self.releases/row["release"]
        if candidate.is_symlink() or not candidate.is_dir():raise ReleaseError("Missing staged release.")
        data=self._verified(candidate,known_good=True)
        if row!={"release":self._name(data),"sequence":data["sequence"],"manifest_sha256":sha256(read_artifact(candidate,"manifest.json",MAX_MANIFEST)).hexdigest()}:
            raise ReleaseError("Staged release journal mismatch.")
        return row
    def _save(self,row):
        fd,temp=tempfile.mkstemp(prefix=".state-",dir=self.root)
        try:
            with os.fdopen(fd,"wb") as out:out.write(encode_canonical(row));out.flush();os.fsync(out.fileno())
            os.replace(temp,self.root/"state.json");sync_dir(self.root)
        finally:Path(temp).unlink(missing_ok=True)
    def poll(self,*,expected_manifest_sha256=None):
        if expected_manifest_sha256 is not None and (type(expected_manifest_sha256) is not str or not re.fullmatch(r"[a-f0-9]{64}",expected_manifest_sha256)):
            raise ReleaseError("Independent exact expected manifest required")
        fd=os.open(self.root/"cache.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:raise ReleaseError("Invalid cache lock.")
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:return "busy",None
            current=self.state();assets=self.source.release()
            def request(name,limit,exact=None,expected=None):
                asset=assets.get(name)
                if type(asset) is not Asset or (exact is not None and asset.size!=exact) or (expected is not None and asset.digest is not None and asset.digest!="sha256:"+expected):
                    raise SourceError("Approved release asset differs from signed metadata.")
                data=self.source.read(asset,limit)
                if not 1<=len(data)<=limit or len(data)!=asset.size or (expected is not None and sha256(data).hexdigest()!=expected):
                    raise SourceError("Approved release asset integrity denied.")
                return data
            raw=request("manifest.json",MAX_MANIFEST);sig=request("manifest.ed25519",64,64)
            if expected_manifest_sha256 is not None and sha256(raw).hexdigest()!=expected_manifest_sha256:
                raise ReleaseError("Approved channel differs from reviewed manifest")
            data=verify_release(raw,sig,self.key,channel=CHANNEL,host_platform=self.host,clock=self.clock)
            name=self._name(data);row={"release":name,"sequence":data["sequence"],"manifest_sha256":sha256(raw).hexdigest()}
            if current is not None:
                if current==row:return "current",self.releases/name
                if row["sequence"]<=current["sequence"]:raise ReleaseError("Replay or release identity equivocation.")
            evidence=request("compatibility.json",MAX_MANIFEST,expected=data["compatibility_sha256"]);verify_compatibility(evidence,data)
            target=self.releases/name
            if target.exists() or target.is_symlink():
                if target.is_symlink() or not target.is_dir() or self._verified(target)!=data or read_artifact(target,"manifest.json",MAX_MANIFEST)!=raw:
                    raise ReleaseError("Existing stage differs from new verified release.")
            else:
                needed=sum(a["size"] for a in data["artifacts"])
                if shutil.disk_usage(self.releases).free<needed*2+1024*1024:raise ReleaseError("Insufficient isolated staging space.")
                with tempfile.TemporaryDirectory(prefix=".incoming-",dir=self.releases) as temp:
                    stage=Path(temp)
                    for artifact in data["artifacts"]:
                        payload=request(artifact["name"],MAX_SIZE,exact=artifact["size"],expected=artifact["sha256"])
                        write_new(stage/artifact["name"],payload)
                    write_new(stage/"manifest.json",raw);write_new(stage/"manifest.ed25519",sig);write_new(stage/"compatibility.json",evidence)
                    self._verified(stage);sync_dir(stage);os.rename(stage,target);sync_dir(self.releases)
            self._save(row)
            return "staged",target
        finally:os.close(fd)
