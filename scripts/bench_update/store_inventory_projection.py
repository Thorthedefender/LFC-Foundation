"""Minimal local TEST owning-store health projection for a future separate read capability.

No listener, caller authority, raw digest, SQL or path is granted here.
"""
from time import time

from lfc_foundation.ecosystem.manifest import ReleaseError,SHA
from .generation_status import generation_status
from .generation_store_inventory import OWNERS
from .migration_preview import LIMIT


def _empty(status,now):
    return {"schema_version":1,"profile":"test","status":status,"observed_at":now,
            "current_sequence":None,"generation":None,"retained_anchor":None,
            "pending_recovery":None,"stores":{},"read_only":True,
            "live_health_checked":False,"operations_enabled":False}


def project(result,*,clock=time):
    now=int(clock())
    empty=_empty("unavailable",now)
    if type(result) is not dict:return empty
    current=result.get("current_manifest_sha256");anchor=result.get("generation_anchor_manifest_sha256")
    migrated=result.get("selected_migrated_generation");recovery=result.get("selected_recovery_generation",False)
    pending=result.get("pending_recovery");sequence=result.get("current_sequence");stamp=result.get("observed_at")
    if (result.get("status")!="verified-committed-generation" or type(result.get("schema_version")) is not int
            or result["schema_version"]!=1 or result.get("profile")!="test"
            or type(result.get("store_inventory_schema_version")) is not int or result["store_inventory_schema_version"]!=1
            or type(current) is not str or not SHA.fullmatch(current) or type(anchor) is not str or not SHA.fullmatch(anchor)
            or any(type(x) is not bool for x in (migrated,recovery,pending)) or recovery and not migrated
            or type(sequence) is not int or not 1<=sequence<=2147483647
            or type(stamp) is not int or not 0<=now-stamp<=30
            or result.get("read_only") is not True or result.get("live_health_checked") is not False
            or result.get("activation_authorized") is not False):
        return empty
    rows=result.get("stores")
    if type(rows) is not dict or set(rows)!=set(OWNERS):return empty
    selected={}
    for name,owner in OWNERS.items():
        row=rows[name]
        if (type(row) is not dict or set(row)!={"owner","integrity","snapshot_bytes","applied_migrations","latest_migration"}
                or row["owner"]!=owner or row["integrity"]!="verified"
                or type(row["snapshot_bytes"]) is not int or not 100<=row["snapshot_bytes"]<=LIMIT
                or type(row["applied_migrations"]) is not int or type(row["latest_migration"]) is not int
                or not 0<=row["applied_migrations"]==row["latest_migration"]<=1000):
            return empty
        # Reconstruct explicitly; no unreviewed hashes, paths, or rows.
        selected[name]={"owner":owner,"integrity":"verified","snapshot_bytes":row["snapshot_bytes"],
                        "applied_migrations":row["applied_migrations"],"latest_migration":row["latest_migration"]}
    return {**empty,"status":"available","observed_at":stamp,"current_sequence":sequence,
            "generation":"recovery" if recovery else "migrated" if migrated else "original",
            "retained_anchor":current!=anchor,"pending_recovery":pending,"stores":selected}


def read_snapshot(root,cache,key,host,migration=None,*,recovery=None,clock=time):
    try:
        result=generation_status(root,cache,key,host,migration,recovery_evidence_sha256=recovery,
                                 clock=clock,include_store_inventory=True)
        return project(result,clock=clock)
    except BlockingIOError:return _empty("busy",int(clock()))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,ReleaseError):return _empty("unavailable",int(clock()))
