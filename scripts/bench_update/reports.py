"""Bounded, UTC-stamped, redacted *test-bench only* release outcome reports."""
from datetime import datetime, timezone
from tempfile import mkstemp
from pathlib import Path
import fcntl
import os
import re
import stat
from uuid import uuid4

from lfc_foundation.ecosystem.engine import protected_dir, sync_dir
from lfc_foundation.ecosystem.manifest import HOSTS, LANES, VERSION
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import encode_canonical, decode_canonical, parse_id

FILE = re.compile(r"report-[0-9]{8}T[0-9]{6}\.[0-9]{6}Z-[a-f0-9-]{36}\.json")
RESULTS = {
    "github-cache": {
        "staged": ("CACHE_STAGED", "stage-only"),
        "current": ("CACHE_CURRENT", "no-change"),
        "busy": ("CACHE_BUSY", "retry-later"),
        "source-unavailable": ("CACHE_SOURCE_UNAVAILABLE", "prior-stage-retained"),
        "verify-denied": ("CACHE_VERIFY_DENIED", "prior-stage-retained"),
        "ci-denied": ("CACHE_CI_DENIED", "stage-only"),
    },
    "connected-readiness": {
        "cohort-denied": ("CONNECTED_COHORT_DENIED", "gate-denied"),
        "account-probe-timeout": ("CONNECTED_ACCOUNT_PROBE_TIMEOUT", "gate-denied"),
        "account-probe-denied": ("CONNECTED_ACCOUNT_PROBE_DENIED", "gate-denied"),
        "diagnostic-activation-denied": ("CONNECTED_DIAGNOSTIC_ACTIVATION_DENIED", "gate-denied"),
        "test-rehearsal-health-failure": ("TEST_REHEARSAL_HEALTH_FAILURE", "gate-denied"),
        "diagnostic-health-denied": ("CONNECTED_DIAGNOSTIC_HEALTH_DENIED", "gate-denied"),
        "backup-preflight-denied": ("CONNECTED_BACKUP_PREFLIGHT_DENIED", "gate-denied"),
        "continuity-denied": ("CONNECTED_CONTINUITY_DENIED", "gate-denied"),
        **{f"{lane}-{phase}": (f"CONNECTED_{lane.upper().replace('-', '_')}_{phase.upper().replace('-', '_')}", "gate-denied")
           for lane in ("staff-service", "registration-service", "website-service", "owner-service")
           for phase in ("doctor-denied", "startup-denied", "endpoint-denied", "process-denied")},
    },
    "host-updater": {
        "activated": ("UPDATE_ACTIVATED", "health-checked"),
        "current": ("UPDATE_CURRENT", "no-change"),
        "busy": ("UPDATE_BUSY", "retry-later"),
        "replay-denied": ("UPDATE_REPLAY_DENIED", "prior-release-retained"),
        "preflight-denied": ("UPDATE_PREFLIGHT_DENIED", "prior-release-retained"),
        "rollback-verified": ("UPDATE_ROLLBACK_VERIFIED", "known-good-restored"),
        "manual-recovery-required": ("UPDATE_MANUAL_RECOVERY_REQUIRED", "manual-recovery-required"),
        "activation-error": ("UPDATE_ACTIVATION_ERROR", "review-required"),
    },
}
MAX_REPORTS = 128
MAX_RECORD = 8192

def release_details(manifest):
    """Project a previously verified manifest. Never include arbitrary metadata."""
    if manifest is None:
        return None
    return {"sequence": manifest["sequence"], "release_id": manifest["release_id"],
            "components": {row["id"]: row["version"] for row in manifest["artifacts"]}}

def validate_report(row):
    if type(row) is not dict or set(row) != {"schema_version","profile","occurred_at_utc",
            "correlation_id","component","host_platform","result","code","recovery","release"}:
        raise ValueError("Invalid report fields")
    if type(row["schema_version"]) is not int or row["schema_version"] != 1 or row["profile"] != "test":
        raise ValueError("Invalid report profile")
    parse_id(row["correlation_id"])
    ts = row["occurred_at_utc"]
    if type(ts) is not str or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z", ts):
        raise ValueError("Invalid UTC timestamp")
    datetime.fromisoformat(ts.replace("Z","+00:00"))
    if row["host_platform"] not in HOSTS or row["component"] not in RESULTS:
        raise ValueError("Unknown report component")
    expected = RESULTS[row["component"]].get(row["result"])
    if expected != (row["code"],row["recovery"]):
        raise ValueError("Unreviewed report outcome")
    release = row["release"]
    if release is not None:
        if type(release) is not dict or set(release) != {"sequence","release_id","components"}:
            raise ValueError("Invalid release projection")
        if type(release["sequence"]) is not int or not 1 <= release["sequence"] <= 2147483647:
            raise ValueError("Invalid release sequence")
        parse_id(release["release_id"])
        components=release["components"]
        if type(components) is not dict or set(components) != set(LANES) or any(type(v) is not str or not VERSION.fullmatch(v) for v in components.values()):
            raise ValueError("Invalid component versions")
    return row

class BenchReportLog:
    def __init__(self, root, *, clock=None):
        self.root=protected_dir(Path(root).absolute())
        self.clock=clock or (lambda:datetime.now(timezone.utc))

    def _records(self):
        records=[]
        for path in self.root.iterdir():
            if not FILE.fullmatch(path.name):
                continue
            info=path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:
                raise ValueError("Unsafe report record")
            row=validate_report(decode_canonical(read_artifact(self.root,path.name,MAX_RECORD)))
            at=datetime.fromisoformat(row["occurred_at_utc"].replace("Z","+00:00"))
            if path.name!=f"report-{at.strftime('%Y%m%dT%H%M%S.%fZ')}-{row['correlation_id']}.json":
                raise ValueError("Report identity mismatch")
            records.append((row["occurred_at_utc"],row["correlation_id"],path,row))
        return sorted(records,key=lambda item:item[:2])

    def append(self, component, platform, result, release=None):
        code,recovery=RESULTS[component][result]
        now=self.clock()
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("UTC-capable report clock required")
        now=now.astimezone(timezone.utc)
        row=validate_report({"schema_version":1,"profile":"test","occurred_at_utc":now.isoformat(timespec="microseconds").replace("+00:00","Z"),
            "correlation_id":str(uuid4()),"component":component,"host_platform":platform,"result":result,"code":code,"recovery":recovery,"release":release})
        raw=encode_canonical(row)
        if len(raw)>MAX_RECORD:
            raise ValueError("Report too large")
        fd=os.open(self.root/".report.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:
                raise ValueError("Unsafe report lock")
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:raise ValueError("Report writer busy") from None
            records=self._records()
            name=f"report-{now.strftime('%Y%m%dT%H%M%S.%fZ')}-{row['correlation_id']}.json"
            pending_fd,pending=mkstemp(prefix=".pending-report-",dir=self.root)
            try:
                with os.fdopen(pending_fd,"wb") as out:
                    out.write(raw);out.flush();os.fsync(out.fileno())
                # Publish atomically without replacing an existing validated record.
                os.link(pending,self.root/name)
            finally:
                Path(pending).unlink(missing_ok=True)
            sync_dir(self.root)
            # Rotate only after a new report is durable; foreign files are untouched.
            for _,_,path,_ in records[:max(0,len(records)-MAX_REPORTS+1)]:
                path.unlink()
            sync_dir(self.root)
            return row
        finally:os.close(fd)

def record_safely(root, component, platform, result, release=None):
    """Report I/O or validation failure cannot change update/rollback outcome."""
    try:
        BenchReportLog(root).append(component,platform,result,release)
        return True
    except (OSError,ValueError,KeyError,TypeError):
        return False
