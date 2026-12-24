"""Exclusive private exact-current TEST dashboard lab launch plan; no activation or key creation."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from time import time

from lfc_foundation.ecosystem.engine import write_new,sync_dir
from lfc_foundation.values import decode_canonical,encode_canonical
from bench_update.operator_status import _root
from database_lab import _profile,need,preview
from owner_reports_relay import disjoint
from owner_status_relay import _exact,HEX


def _context(profile_path,profile_sha,host_sha,workspace,key_path,key_sha):
    path,profile,_,root,_,_,_=_profile(profile_path,profile_sha,host_sha)
    workspace=_root(workspace);info=workspace.stat()
    protected=(root,path.parent,profile.baseline,profile.trusted,profile.cert,profile.key)
    need(all(disjoint(workspace,p) for p in protected) and (key_path is None)==(key_sha is None))
    key=Path(key_path).absolute() if key_path is not None else None
    if key is not None:need(all(disjoint(key,p) for p in (*protected,workspace)) and len(_exact(key,key_sha,32,private=True))==32)
    return profile,workspace,info.st_dev,info.st_ino,key,protected


@dataclass(frozen=True)
class LabDashboardPlan:
    profile_sha:str
    host_sha:str
    manifest_sha:str
    workspace:Path
    device:int
    inode:int
    key_path:Path|None
    key_sha:str|None


def load_plan(path,expected_sha,profile_path,profile):
    path=Path(path).absolute();raw=_exact(path,expected_sha,8192,private=True);value=decode_canonical(raw)
    fields={"schema_version","profile","operation","operator_profile_sha256","host_binding_sha256","current_manifest_sha256","workspace","workspace_device","workspace_inode","backup_key","backup_key_sha256","activation_authorized","production_authorized"}
    need(type(value) is dict and set(value)==fields and type(value["schema_version"]) is int and value["schema_version"]==1
         and value["profile"]=="test" and value["operation"]=="local-independent-empty-lab-dashboard"
         and value["activation_authorized"] is False and value["production_authorized"] is False
         and type(value["current_manifest_sha256"]) is str and HEX.fullmatch(value["current_manifest_sha256"])
         and type(value["workspace"]) is str and type(value["workspace_device"]) is int and type(value["workspace_inode"]) is int)
    current,workspace,device,inode,key,protected=_context(profile_path,value["operator_profile_sha256"],value["host_binding_sha256"],value["workspace"],value["backup_key"],value["backup_key_sha256"])
    need(current==profile and str(workspace)==value["workspace"] and (device,inode)==(value["workspace_device"],value["workspace_inode"])
         and (str(key) if key else None)==value["backup_key"]
         and all(disjoint(path,p) for p in (*protected,workspace,*((key,) if key else ()))))
    return LabDashboardPlan(value["operator_profile_sha256"],value["host_binding_sha256"],value["current_manifest_sha256"],workspace,device,inode,key,value["backup_key_sha256"])


def export(profile_path,profile_sha,host_sha,manifest_sha,workspace,output,key_path=None,key_sha=None,*,clock=time):
    profile,workspace,device,inode,key,protected=_context(profile_path,profile_sha,host_sha,workspace,key_path,key_sha)
    preview(profile_path,profile_sha,host_sha,manifest_sha,clock=clock)
    output=Path(output).absolute();need(_root(output.parent)==output.parent and all(disjoint(output,p) for p in (*protected,workspace,*((key,) if key else ()))))
    value={"schema_version":1,"profile":"test","operation":"local-independent-empty-lab-dashboard","operator_profile_sha256":profile_sha,
           "host_binding_sha256":host_sha,"current_manifest_sha256":manifest_sha,"workspace":str(workspace),"workspace_device":device,"workspace_inode":inode,
           "backup_key":str(key) if key else None,"backup_key_sha256":key_sha,"activation_authorized":False,"production_authorized":False}
    raw=encode_canonical(value);sha=sha256(raw).hexdigest();write_new(output,raw);sync_dir(output.parent)
    plan=load_plan(output,sha,profile_path,profile);need(plan.manifest_sha==manifest_sha)
    return {"status":"reviewed-test-lab-dashboard-plan-exported","plan_sha256":sha,"backup_restore_configured":key is not None,"activation_authorized":False,"production_authorized":False}
