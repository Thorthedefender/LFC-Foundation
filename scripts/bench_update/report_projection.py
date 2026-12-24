"""Read-only bounded UTC TEST bench outcome projection; no path or raw record."""
from pathlib import Path
from time import time

from .operator_status import _locked,_root
from .reports import BenchReportLog,MAX_REPORTS,FILE

RECENT=20
MAX_DIRECTORY_ENTRIES=MAX_REPORTS+32


def read_report_snapshot(cache,*,clock=time):
    """Existing verified cache only; distinguish empty, busy and unavailable."""
    result={"schema_version":1,"profile":"test","status":"unavailable",
            "observed_at":int(clock()),"rows":[],"live_health_verified":False,"operations_enabled":False}
    try:
        root=_root(Path(cache).absolute())/"reports"
        try:root.lstat()
        except FileNotFoundError:
            return {**result,"status":"available"}
        root=_root(root)
        lock=root/".report.lock"
        try:lock.lstat()
        except FileNotFoundError:
            if any(root.iterdir()):return result
            return {**result,"status":"available"}
        with _locked(lock):
            entries=records=0
            for path in root.iterdir():
                entries+=1
                if FILE.fullmatch(path.name):records+=1
                if entries>MAX_DIRECTORY_ENTRIES or records>MAX_REPORTS:return result
            rows=BenchReportLog(root)._records()
            if len(rows)!=records or len(rows)>MAX_REPORTS:return result
            view=[]
            for _,__,___,row in rows[-RECENT:]:
                view.append({**{key:row[key] for key in ("occurred_at_utc","component","result","code","recovery")},
                             "release_sequence":row["release"]["sequence"] if row["release"] is not None else None})
            return {**result,"status":"available","rows":view}
    except BlockingIOError:return {**result,"status":"busy"}
    except (OSError,ValueError,TypeError,KeyError,RuntimeError):return result
