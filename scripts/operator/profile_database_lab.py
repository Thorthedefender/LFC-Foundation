"""Explicitly enabled local-only dashboard adapter for a separate empty TEST lab."""
from pathlib import Path
from uuid import uuid4

from bench_update.operator_status import _root
from database_lab import _profile,need,preview,create
from database_lab_recovery import inspect,rehearse
from owner_reports_relay import disjoint
from owner_status_relay import _exact


class LabPanel:
    def __init__(self,path,profile,workspace,profile_sha,host_sha,*,key_path=None,key_sha=None,review_plan=None):
        self.path=Path(path).absolute();self.profile=profile
        self.profile_sha,self.host_sha=profile_sha,host_sha
        self.workspace=_root(workspace)
        self.key_path=Path(key_path).absolute() if key_path is not None else None;self.key_sha=key_sha
        need((self.key_path is None)==(key_sha is None))
        self.review_plan=review_plan;self.plan_binding=None
        if review_plan is not None:
            from profile_database_lab_plan import load_plan
            self.plan_binding=load_plan(*review_plan,self.path,self.profile)
        self.latest=None;self._verify()

    def _verify(self):
        path,profile,key,root,_,_,_=_profile(self.path,self.profile_sha,self.host_sha)
        need(profile==self.profile and _root(self.workspace)==self.workspace)
        protected=(root,path.parent,profile.baseline,profile.trusted,profile.cert,profile.key)
        need(all(disjoint(self.workspace,p) for p in protected))
        if self.key_path is not None:
            need(all(disjoint(self.key_path,p) for p in (*protected,self.workspace)) and len(_exact(self.key_path,self.key_sha,32,private=True))==32)
        if self.review_plan is not None:
            from profile_database_lab_plan import load_plan
            plan=load_plan(*self.review_plan,self.path,self.profile)
            need(plan==self.plan_binding and (plan.workspace,plan.profile_sha,plan.host_sha,plan.key_path,plan.key_sha)==
                 (self.workspace,self.profile_sha,self.host_sha,self.key_path,self.key_sha))

    def review_create(self,current):
        self._verify()
        if self.plan_binding is not None:need(current==self.plan_binding.manifest_sha)
        plan=preview(self.path,self.profile_sha,self.host_sha,current)
        return {"kind":"create","manifest":current,"plan_sha256":plan["plan_sha256"],"sequence":plan["plan"]["current_sequence"],"stores":plan["plan"]["stores"]}

    def confirm_create(self,review):
        self._verify();need(review==self.review_create(review["manifest"]))
        lab=self.workspace/("lab-"+str(uuid4()))
        result=create(self.path,self.profile_sha,self.host_sha,review["manifest"],review["plan_sha256"],lab)
        need(result["created"] is True and result["active_generation_changes"] is False)
        self.latest=(review["manifest"],review["plan_sha256"],result["receipt_sha256"],lab)
        return self.inspect_latest()

    def _args(self):
        self._verify();need(self.latest is not None)
        return (self.path,self.profile_sha,self.host_sha,*self.latest)

    def inspect_latest(self):
        result=inspect(*self._args());need(result["read_only"] is True)
        return {"lab":self.latest[-1].name,"receipt_sha256":self.latest[2],"stores":result["stores"]}

    def review_recovery(self):
        need(self.key_path is not None)
        meta=self.inspect_latest()
        return {"kind":"backup-restore","lab":meta["lab"],"receipt_sha256":meta["receipt_sha256"],"stores":meta["stores"]}

    def confirm_recovery(self,review):
        need(review==self.review_recovery())
        target=self.workspace/("proof-"+str(uuid4()))
        result=rehearse(*self._args(),key_path=self.key_path,key_sha=self.key_sha,output=target)
        need(result["active_generation_changes"] is False and all(r["isolated_restore_verified"] for r in result["stores"].values()))
        return {"proof":target.name,"receipt_sha256":result["receipt_sha256"]}
