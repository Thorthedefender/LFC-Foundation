"""Actual disposable test runtime; no production host manager or arbitrary shell."""
from hashlib import sha256
from pathlib import Path
import json,os,subprocess,sys
from time import monotonic,sleep
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from ..values import new_id
from ..release.artifacts import read_artifact
from .manifest import parse_release,MAX_MANIFEST,ReleaseError
from .engine import TestHostRuntime,protected_dir,write_new


class FixtureRuntime(TestHostRuntime):
    def __init__(self,root):
        self.root=protected_dir(Path(root).absolute());self.backups=protected_dir(self.root/"backups")
        self.data=self.root/"synthetic-state";self.beat=self.root/"heartbeat";self.child=None
        if not self.data.exists():write_new(self.data,b"synthetic persistent state")
        self.key=AESGCM(os.urandom(32))

    def _state(self):return read_artifact(self.root,"synthetic-state",1024*1024)

    def prepare(self,_current):
        raw=self._state();digest=sha256(raw).hexdigest();nonce=os.urandom(12);name=new_id();aad=name.encode()
        sealed=nonce+self.key.encrypt(nonce,raw,aad);write_new(self.backups/(name+".lfcb"),sealed)
        if self.key.decrypt(sealed[:12],sealed[12:],aad)!=raw:raise ReleaseError("Fixture backup verification failed.")
        return digest

    def continuity(self,expected):
        return sha256(self._state()).hexdigest()==expected

    def _artifact(self,release):
        data=parse_release(read_artifact(release,"manifest.json",MAX_MANIFEST))
        row=next(r for r in data["artifacts"] if r["id"]=="owner-service")
        return release/row["name"],row["version"]

    def activate(self,release):
        self.stop();self.beat.unlink(missing_ok=True);artifact,_=self._artifact(release)
        # Only the already verified, signed synthetic fixture release lane.
        self.child=subprocess.Popen([sys.executable,"-I",str(artifact),str(self.beat),str(os.getpid())],cwd=self.root,
                                    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        deadline=monotonic()+3
        while monotonic()<deadline:
            if self.health(release):return
            if self.child.poll() is not None:break
            sleep(.05)
        self.stop();raise ReleaseError("Synthetic candidate failed readiness.")

    def health(self,release):
        if release is None:return self.child is None or self.child.poll() is not None
        if self.child is None or self.child.poll() is not None:return False
        try:
            _,version=self._artifact(release)
            beat=json.loads(self.beat.read_text())
            return beat["version"]==version and 0<=monotonic()-beat["monotonic"]<=2
        except (OSError,ValueError,KeyError,TypeError):return False

    def stop(self):
        if self.child is not None and self.child.poll() is None:
            self.child.terminate()
            try:self.child.wait(timeout=3)
            except subprocess.TimeoutExpired:self.child.kill();self.child.wait(timeout=3)
        self.child=None
