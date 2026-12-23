"""Bounded local requests to check existing approved CI sooner.

A wake is not release approval, does not choose a candidate, and cannot run CI.
The supervisor retains its exclusive lease and exact normal CI activation gates.
"""
from contextlib import contextmanager
from pathlib import Path
from tempfile import mkstemp
from time import time
import fcntl,os,re,stat
from lfc_foundation.ecosystem.engine import protected_dir,sync_dir
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import decode_canonical,encode_canonical,parse_id

_HASH=re.compile("[0-9a-f]{64}")
_RESULTS={"activated","current","rollback-verified","manual-recovery-required","activation-error","stage-denied",
          "ci-denied","preflight-denied","replay-denied","source-unavailable","verify-denied","busy"}
_FIELDS={"request_id","manifest_sha256","queued_at","expires_at","claimed_at","status","result"}
TTL=1800
COOLDOWN=60
LIMIT=128


class WakeMailbox:
    def __init__(self,root,*,clock=time):
        self.root=protected_dir(Path(root).absolute());self.clock=clock
        self.path=self.root/"wake-request.json"

    @contextmanager
    def _lock(self):
        fd=os.open(self.root/"wake-request.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:raise ValueError("Invalid wake lock")
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            yield
        finally:os.close(fd)

    def _read(self):
        return self.read_records(self.root)

    @staticmethod
    def read_records(root):
        """Validate a bounded snapshot under the caller's mailbox lock."""
        path=root/"wake-request.json"
        if not path.exists() and not path.is_symlink():return []
        info=path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:raise ValueError("Invalid wake record")
        value=decode_canonical(read_artifact(root,path.name,128*1024))
        if (type(value) is not dict or set(value)!={"schema_version","profile","requests"}
            or type(value["schema_version"]) is not int or value["schema_version"]!=1 or value["profile"]!="test"
            or type(value["requests"]) is not list or len(value["requests"])>LIMIT):
            raise ValueError("Invalid wake history")
        ids=set();active=0;last=-1
        for row in value["requests"]:
            if (type(row) is not dict or set(row)!=_FIELDS
                or type(row["manifest_sha256"]) is not str or not _HASH.fullmatch(row["manifest_sha256"])
                or type(row["queued_at"]) is not int or type(row["expires_at"]) is not int or not 0<=row["queued_at"]<row["expires_at"]
                or row["expires_at"]-row["queued_at"]!=TTL or row["queued_at"]<last
                or row["status"] not in ("queued","processing","processed","expired","stale","abandoned")):
                raise ValueError("Invalid wake request")
            parse_id(row["request_id"])
            if row["request_id"] in ids:raise ValueError("Duplicate wake request")
            ids.add(row["request_id"]);last=row["queued_at"]
            if row["status"] in ("queued","processing"):active+=1
            claimed=row["claimed_at"]
            if row["status"] in ("processing","processed","abandoned"):
                if type(claimed) is not int or not row["queued_at"]<=claimed<row["expires_at"]:raise ValueError("Invalid wake claim")
            elif claimed is not None:raise ValueError("Unexpected wake claim")
            if row["status"]=="processed":
                if row["result"] not in _RESULTS:raise ValueError("Invalid wake result")
            elif row["result"] is not None:raise ValueError("Invalid pending wake result")
        if active>1:raise ValueError("Multiple active wakes")
        return value["requests"]

    def _save(self,rows):
        fd,name=mkstemp(prefix=".wake-",dir=self.root)
        try:
            with os.fdopen(fd,"wb") as out:
                out.write(encode_canonical({"schema_version":1,"profile":"test","requests":rows}));out.flush();os.fsync(out.fileno())
            os.replace(name,self.path);sync_dir(self.root)
        finally:Path(name).unlink(missing_ok=True)

    def _expire(self,rows):
        now=int(self.clock());changed=False
        for row in rows:
            if row["status"]=="queued" and not row["queued_at"]<=now<row["expires_at"]:
                row["status"]="expired";changed=True
        if changed:self._save(rows)
        return rows

    def queue(self,request_id,manifest_sha256):
        parse_id(request_id)
        if type(manifest_sha256) is not str or not _HASH.fullmatch(manifest_sha256):raise ValueError("Exact manifest review required")
        with self._lock():
            rows=self._expire(self._read())
            for row in rows:
                if row["request_id"]==request_id:
                    if row["manifest_sha256"]!=manifest_sha256:raise ValueError("Wake request replay conflict")
                    return row
            if len(rows)>=LIMIT:raise ValueError("Wake history capacity; use regular approved CI cadence")
            if any(r["status"] in ("queued","processing") for r in rows):raise ValueError("A wake is already active")
            now=int(self.clock())
            if rows and now<rows[-1]["queued_at"]:raise ValueError("Wake clock regressed")
            claimed=[r["claimed_at"] for r in rows if r["claimed_at"] is not None]
            if claimed and now-max(claimed)<COOLDOWN:raise ValueError("Wake cooldown active")
            row={"request_id":request_id,"manifest_sha256":manifest_sha256,"queued_at":now,"expires_at":now+TTL,
                 "claimed_at":None,"status":"queued","result":None}
            rows.append(row);self._save(rows);return row

    def pending(self):
        with self._lock():
            return next((r for r in self._expire(self._read()) if r["status"]=="queued"),None)

    def abandon_processing(self):
        # Called only under exclusive supervisor session lease after recovery.
        # Never replay an uncertain earlier accelerated check.
        with self._lock():
            rows=self._expire(self._read());changed=False
            for row in rows:
                if row["status"]=="processing":row["status"]="abandoned";changed=True
            if changed:self._save(rows)

    def claim_current(self,manifest_sha256):
        """Durably claim before any accelerated check, if still reviewed."""
        with self._lock():
            rows=self._expire(self._read())
            row=next((r for r in rows if r["status"]=="queued"),None)
            if row is None:return None
            if row["manifest_sha256"]!=manifest_sha256:
                row["status"]="stale";self._save(rows);return None
            moment=int(self.clock())
            if not row["queued_at"]<=moment<row["expires_at"]:
                row["status"]="expired";self._save(rows);return None
            row["status"]="processing";row["claimed_at"]=moment;self._save(rows);return row

    def complete(self,request_id,result):
        if result not in _RESULTS:result="activation-error"
        with self._lock():
            rows=self._read()
            row=next((r for r in rows if r["request_id"]==request_id and r["status"]=="processing"),None)
            if row is not None:
                row["status"]="processed";row["result"]=result;self._save(rows)
