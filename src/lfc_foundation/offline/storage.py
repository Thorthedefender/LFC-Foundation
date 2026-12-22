"""Protected POSIX encrypted queue snapshot and compare-and-save revision."""
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
import os
import stat
import tempfile
try:
    import fcntl
except ImportError:
    fcntl=None
from ..config import Config,ConfigError,validate_config
from ..values import encode_canonical,decode_canonical,ValueContractError
from .models import OfflineLease,QueueOperation,epoch
from .crypto import EnvelopeCipher,MAX_ENVELOPE
from .errors import OfflineError

_MAX_OPS=256
_MAX_REVISIONS=4096


class EncryptedQueueStore:
    """Single device/lease root, trusted absolute directory and owner-only files."""
    def __init__(self,config:Config,root:Path,lease:OfflineLease,cipher:EnvelopeCipher):
        if (type(config) is not Config or config.profile not in ("local","test")
            or not isinstance(root,Path) or not root.is_absolute() or type(lease) is not OfflineLease or type(cipher) is not EnvelopeCipher):
            raise OfflineError("QUEUE_CONFIG","Local/test protected queue configuration required.")
        try:validate_config(asdict(config))
        except ConfigError as exc:raise OfflineError('QUEUE_CONFIG','Invalid local/test configuration.') from exc
        if os.name!="posix" or fcntl is None or not hasattr(os,"O_NOFOLLOW"):
            raise OfflineError("QUEUE_PLATFORM","Protected POSIX queue adapter unavailable for platform.")
        self.root=root;self.lease=lease;self._cipher=cipher
        self._aad=encode_canonical({"schema_version":1,"lease":lease.wire()})
        try:
            root.mkdir(mode=0o700,parents=True,exist_ok=True)
            self._check_root()
        except OSError as exc:raise OfflineError("QUEUE_PATH","Could not initialize protected queue directory.") from exc

    def _check_root(self):
        s=self.root.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode & 0o077:
            raise OfflineError("QUEUE_PERMISSIONS","Owner-only nonsymlink queue directory required.")

    @staticmethod
    def _check_file(s):
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode & 0o077:
            raise OfflineError("QUEUE_PERMISSIONS","Owner-only regular queue file required.")

    @contextmanager
    def _locked(self):
        fd=None
        try:
            self._check_root()
            fd=os.open(self.root/".queue.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
            self._check_file(os.fstat(fd))
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError as exc:raise OfflineError("QUEUE_BUSY","Queue writer is busy.") from exc
            yield
        except OSError as exc:raise OfflineError("QUEUE_IO","Protected queue operation failed.") from exc
        finally:
            if fd is not None:os.close(fd)

    def _read(self):
        path=self.root/"queue.lfc"
        try:fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        except FileNotFoundError:return 0,()
        try:
            self._check_file(os.fstat(fd));data=bytearray()
            while len(data)<=MAX_ENVELOPE:
                chunk=os.read(fd,min(65536,MAX_ENVELOPE+1-len(data)))
                if not chunk:break
                data.extend(chunk)
        finally:os.close(fd)
        try:state=decode_canonical(self._cipher.decrypt(bytes(data),self._aad))
        except ValueContractError as exc:raise OfflineError("QUEUE_FORMAT","Encrypted state invalid.") from exc
        if (type(state) is not dict or set(state)!={"revision","operations"} or not epoch(state["revision"])
            or not 1<=state["revision"]<=_MAX_REVISIONS or type(state["operations"]) is not list or len(state["operations"])>_MAX_OPS):
            raise OfflineError("QUEUE_FORMAT","Encrypted state invalid.")
        ops=tuple(QueueOperation.from_wire(x) for x in state["operations"])
        if len({x.id for x in ops})!=len(ops):
            raise OfflineError("QUEUE_FORMAT","Duplicate persisted operation.")
        self._validate_ops(ops)
        return state['revision'],ops

    def _validate_ops(self,ops):
        for op in ops:
            if op.action not in self.lease.actions or not self.lease.issued_at<=op.created_at<self.lease.expires_at:
                raise OfflineError('QUEUE_FORMAT','Operation outside encrypted lease scope.')
            if op.status=='confirmed' and op.result_revision!=op.expected_revision+1:
                raise OfflineError('QUEUE_FORMAT','Invalid confirmed revision.')
            if op.status=='conflict' and op.result_revision==op.expected_revision:
                raise OfflineError('QUEUE_FORMAT','Invalid conflicting revision.')

    @staticmethod
    def _transition(prior,new):
        if len(new)<len(prior):raise OfflineError('QUEUE_TRANSITION','Pending or terminal history cannot be discarded.')
        for old,updated in zip(prior,new):
            if (old.id,old.resource_id,old.action,old.expected_revision,old.created_at)!=(updated.id,updated.resource_id,updated.action,updated.expected_revision,updated.created_at):
                raise OfflineError('QUEUE_TRANSITION','Operation identity and request are immutable.')
            if old.status!='pending' and old!=updated:
                raise OfflineError('QUEUE_TRANSITION','Terminal outcome cannot be overwritten.')
        if any(op.status!='pending' for op in new[len(prior):]):
            raise OfflineError('QUEUE_TRANSITION','New operations must start pending.')

    def load(self):
        with self._locked():return self._read()

    def save(self,expected_revision,operations):
        if (not epoch(expected_revision) or type(operations) is not tuple or len(operations)>_MAX_OPS
            or any(type(op) is not QueueOperation for op in operations) or len({x.id for x in operations})!=len(operations)):
            raise OfflineError("QUEUE_FORMAT","Invalid queue snapshot.")
        with self._locked():
            current,prior=self._read()
            if expected_revision!=current:raise OfflineError("QUEUE_CONFLICT","Queue writer has stale revision; reopen.")
            self._validate_ops(operations)
            self._transition(prior,operations)
            new=current+1
            if new>_MAX_REVISIONS:raise OfflineError('QUEUE_CAPACITY','Queue revision limit reached; rotate lease/key with reviewed reconciliation.')
            try:body=encode_canonical({"revision":new,"operations":[op.wire() for op in operations]})
            except ValueContractError as exc:raise OfflineError("QUEUE_FORMAT","Queue state exceeds value profile.") from exc
            envelope=self._cipher.encrypt(body,self._aad)
            # One owner-only encrypted temporary file, atomically replaced under lock.
            fd,name=tempfile.mkstemp(dir=self.root,prefix=".queue-next-")
            try:
                with os.fdopen(fd,"wb") as out:
                    out.write(envelope);out.flush();os.fsync(out.fileno())
                os.replace(name,self.root/"queue.lfc")
                parent=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try:os.fsync(parent)
                finally:os.close(parent)
            finally:
                if os.path.exists(name):os.unlink(name)
            return new
