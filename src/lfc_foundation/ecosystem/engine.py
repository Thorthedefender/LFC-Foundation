"""Locked staged TEST-only update with durable journal and known-good rollback."""
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from time import time
import fcntl,hmac,os,re,shutil,stat,tempfile

from ..config import Config
from ..security import SecretValue
from ..values import encode_canonical,decode_canonical
from ..release.artifacts import read_artifact
from .manifest import verify_release,verify_compatibility,verify_artifacts,ReleaseError,CHANNELS,HOSTS,MAX_MANIFEST
from .transport import FixedTlsSource
from .status import snapshot, unavailable

_RELEASE_DIR=re.compile(r"r-[0-9]{10}-[a-f0-9-]{36}")
_HEX=re.compile(r"[a-f0-9]{64}")


class TestHostRuntime:
    """Trusted host-local adapter contract; only synthetic fixture is shipped."""
    def prepare(self,current):raise NotImplementedError
    def activate(self,release):raise NotImplementedError
    def health(self,release):raise NotImplementedError
    def continuity(self,expected):raise NotImplementedError
    def stop(self):raise NotImplementedError


def protected_dir(path):
    path.mkdir(mode=0o700,parents=True,exist_ok=True)
    info=path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:raise ReleaseError("Protected local test directory required.")
    return path


def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def write_new(path,data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as out:out.write(data);out.flush();os.fsync(out.fileno())


class HostUpdater:
    def __init__(self,config,root,source,public_key,channel,host_platform,runtime,*,clock=time):
        if type(config) is not Config or config.profile!="test" or type(source) is not FixedTlsSource or source.channel!=channel or channel not in CHANNELS or host_platform not in HOSTS or type(public_key) is not bytes or len(public_key)!=32 or not isinstance(runtime,TestHostRuntime):
            raise ReleaseError("Explicit test-only update configuration required.")
        self.root=protected_dir(Path(root).absolute());self.releases=protected_dir(self.root/"releases")
        self.source,self.public_key,self.channel,self.host_platform,self.runtime,self.clock=source,public_key,channel,host_platform,runtime,clock

    @contextmanager
    def locked(self):
        fd=os.open(self.root/"update.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:raise ReleaseError("Invalid update lock.")
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:yield False;return
            yield True
        finally:os.close(fd)

    @staticmethod
    def initial():
        return {"current":None,"highwater":0,"pending":None,"blocked":False,"last_result":"not-started"}

    def state(self):
        path=self.root/"state.json"
        if not path.exists() and not path.is_symlink():return self.initial()
        state=decode_canonical(read_artifact(self.root,"state.json",8192))
        if type(state) is not dict or set(state)!=set(self.initial()) or type(state["highwater"]) is not int or not 0<=state["highwater"]<=2147483647 or type(state["blocked"]) is not bool or type(state["last_result"]) is not str:
            raise ReleaseError("Invalid update journal.")
        if state["current"] is not None:self._dir(state["current"])
        pending=state["pending"]
        if pending is not None:
            if type(pending) is not dict or set(pending)!={"previous","candidate","continuity"} or pending["previous"]!=state["current"] or not isinstance(pending["continuity"],str) or not _HEX.fullmatch(pending["continuity"]):
                raise ReleaseError("Invalid activation journal.")
            self._dir(pending["candidate"])
        return state

    def _save(self,state):
        fd,temp=tempfile.mkstemp(prefix=".state-",dir=self.root)
        try:
            with os.fdopen(fd,"wb") as out:out.write(encode_canonical(state));out.flush();os.fsync(out.fileno())
            os.replace(temp,self.root/"state.json");sync_dir(self.root)
        finally:Path(temp).unlink(missing_ok=True)

    def _dir(self,name):
        if type(name) is not str or not _RELEASE_DIR.fullmatch(name):raise ReleaseError("Invalid local release identity.")
        path=self.releases/name
        if path.is_symlink() or not path.is_dir():raise ReleaseError("Missing immutable release.")
        return path

    def _existing(self,name):
        path=self._dir(name)
        data=verify_release(read_artifact(path,"manifest.json",MAX_MANIFEST),read_artifact(path,"manifest.ed25519",64),self.public_key,
            channel=self.channel,host_platform=self.host_platform,clock=self.clock,known_good=True)
        verify_compatibility(read_artifact(path,"compatibility.json",MAX_MANIFEST),data);verify_artifacts(path,data)
        if name!=self._name(data):raise ReleaseError("Recorded release identity mismatch.")
        return path,data

    @staticmethod
    def _name(data):return f"r-{data['sequence']:010d}-{data['release_id']}"

    def _stage(self,data,raw,sig,evidence):
        name=self._name(data);destination=self.releases/name
        if destination.exists() or destination.is_symlink():
            existing,_=self._existing(name)
            if read_artifact(existing,"manifest.json",MAX_MANIFEST)!=raw:raise ReleaseError("Release identity equivocation.")
            return name
        needed=sum(row["size"] for row in data["artifacts"])
        if shutil.disk_usage(self.releases).free<needed*2+1024*1024:raise ReleaseError("Insufficient staging storage.")
        with tempfile.TemporaryDirectory(prefix=".incoming-",dir=self.releases) as temp:
            stage=Path(temp)
            for row in data["artifacts"]:self.source.artifact(row,stage)
            verify_artifacts(stage,data)
            write_new(stage/"manifest.json",raw);write_new(stage/"manifest.ed25519",sig);write_new(stage/"compatibility.json",evidence)
            sync_dir(stage);os.rename(stage,destination);sync_dir(self.releases)
        return name

    def _recover(self,state):
        pending=state["pending"]
        if pending is None:raise ReleaseError("No pending journal.")
        previous=pending["previous"]
        try:
            if previous is None:
                self.runtime.stop();restored=self.runtime.health(None)
            else:
                release,_=self._existing(previous)
                self.runtime.activate(release);restored=self.runtime.health(release)
            continuity=self.runtime.continuity(pending["continuity"])
        except Exception:restored=False;continuity=False
        state["pending"]=None;state["blocked"]=not(restored and continuity)
        state["last_result"]="rollback-verified" if not state["blocked"] else "manual-recovery-required"
        self._save(state);return state["last_result"]

    def poll_once(self):
        """Same path for pull and authorized signal. Does not install OS/native clients."""
        with self.locked() as acquired:
            if not acquired:return "busy"
            try:state=self.state()
            except Exception:return "manual-recovery-required"
            if state["blocked"]:return "manual-recovery-required"
            if state["pending"] is not None:return self._recover(state)
            try:
                raw=self.source.fetch("manifest.json",MAX_MANIFEST);sig=self.source.fetch("manifest.ed25519",64)
                data=verify_release(raw,sig,self.public_key,channel=self.channel,host_platform=self.host_platform,clock=self.clock)
                seq=data["sequence"];name=self._name(data)
                if name==state["current"]:
                    release,_=self._existing(name)
                    if read_artifact(release,"manifest.json",MAX_MANIFEST)!=raw:raise ReleaseError("Release identity equivocation.")
                    if not self.runtime.health(release):raise ReleaseError("Current release not healthy.")
                    return "current"
                if seq<=state["highwater"]:return "replay-denied"
                evidence=self.source.fetch("compatibility.json",MAX_MANIFEST);verify_compatibility(evidence,data)
                name=self._stage(data,raw,sig,evidence);release,_=self._existing(name)
                current=self._existing(state["current"])[0] if state["current"] else None
                if not self.runtime.health(current):raise ReleaseError("Current service preflight failed.")
                continuity=self.runtime.prepare(current)
                if type(continuity) is not str or not _HEX.fullmatch(continuity):raise ReleaseError("Invalid continuity evidence.")
            except Exception:return "preflight-denied"
            # Journal is durable before stopping or activating anything. Sequence
            # is consumed even on failure; a failed release is never blindly retried.
            state["highwater"]=seq;state["pending"]={"previous":state["current"],"candidate":name,"continuity":continuity}
            state["last_result"]="activating";self._save(state)
            try:
                self.runtime.activate(release)
                if not self.runtime.health(release) or not self.runtime.continuity(continuity):raise ReleaseError("Activation health or continuity failed.")
            except Exception:return self._recover(state)
            state["current"]=name;state["pending"]=None;state["last_result"]="activated";self._save(state)
            return "activated"

    def report(self):
        """Locked, redacted committed-state report; never polls or activates."""
        try:
            with self.locked() as acquired:
                return snapshot(self) if acquired else unavailable("busy")
        except Exception:
            return unavailable("unavailable")

    def signal(self,supplied,expected):
        """Authenticated test notification carries no artifact path or command."""
        if type(expected) is not SecretValue or type(supplied) is not SecretValue or not hmac.compare_digest(supplied.reveal_bytes(),expected.reveal_bytes()):
            return "signal-denied"
        return self.poll_once()
