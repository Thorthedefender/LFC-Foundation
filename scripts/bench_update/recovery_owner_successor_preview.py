"""Exact TEST owner-only successor read-only preview over selected recovery v3.

No journal selection, copy/migration, generation link, service activation or
runtime admission. Exact successor pins are independent of the signed input.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import run
from time import time
import json,sys

from lfc_foundation.ecosystem.engine import write_new
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST,verify_release
from lfc_foundation.release.artifacts import read_artifact
from .cache import CHANNEL
from .ci_gate import verify_ci
from .credential_migration_preview import _pins
from .generation_validation import _sha
from .migration_preview import _check,_digest
from .operator_status import _ExistingJournal,_locked,_root
from .persistent_runtime import CONFIG,private_read
from .recovery_generation_stage import V3_TARGET,V3_COMMITS
from .recovery_generation_validation import verify_committed
from .reviewed_adapter import verify_successor

# The only changed lanes: exact Owner37 and its two native report clients.
PINS={**V3_TARGET,
      "owner-service":("0.1.0-dev.37","7d902d25dd6dde6fccdb027677612614f81da7cfa9f9aa03e414c4cff45f7451"),
      "owner-windows":("0.1.0-dev.23","f30092e9a988d7a1424b12a7b4c5271b83c5b6275ec79c5f4388a4072b1f2367"),
      "owner-android":("0.1.0-dev.21","cc660579c6859f92590ec6d02c9721f366f234eb5efbcef5e362d90271f855ec")}
COMMITS={**V3_COMMITS,"owner-service":"a407d620668bdca0aa98bf5584b417ef0ef479b0",
         "owner-windows":"457839aa10cf23209de8580e64180d6423593349","owner-android":"457839aa10cf23209de8580e64180d6423593349"}

def candidate_proof(path,key,host,expected,p256,p256_sha,policy,policy_sha,evidence,signature,reader,clock):
    return _candidate_proof(path,key,host,expected,p256,p256_sha,policy,policy_sha,evidence,signature,reader,clock,PINS,COMMITS)


def _candidate_proof(path,key,host,expected,p256,p256_sha,policy,policy_sha,evidence,signature,reader,clock,pins,commits):
    from ecosystem_release import verify
    _check(type(key) is bytes and len(key)==32 and type(p256) is bytes and len(p256)==65
          and _digest(p256)==p256_sha and _digest(policy)==policy_sha and _sha(expected))
    raw=read_artifact(path,"manifest.json",MAX_MANIFEST);_check(_digest(raw)==expected)
    manifest=verify_release(raw,read_artifact(path,"manifest.ed25519",64),key,channel=CHANNEL,host_platform=host,clock=clock)
    _pins(manifest,pins)
    _check({r["id"]:r["source_commit"] for r in manifest["artifacts"]}==commits)
    with TemporaryDirectory(prefix="lfc-owner-successor-trust-",dir="/tmp") as td:
        ed=Path(td)/"ed.pub";companion=Path(td)/"p256.pub"
        write_new(ed,key);write_new(companion,p256)
        verify(path,ed,CHANNEL,host,require_native_receipts=True,p256_key=companion,require_p256=True)
    _check(verify_ci(policy,evidence,signature,key,raw,reader) is True and read_artifact(path,"manifest.json",MAX_MANIFEST)==raw)
    return manifest

def preview(root,cache,key,host,candidate,expected_current,anchor,recovery_evidence,expected_target,*,
            p256,p256_sha,policy,policy_sha,evidence,signature,reader,clock=time):
    root,cache,candidate=map(_root,(root,cache,candidate))
    _check(all(a!=b and a not in b.parents and b not in a.parents for a,b in ((root,cache),(root,candidate),(cache,candidate))))
    args=(candidate,key,host,expected_target,p256,p256_sha,policy,policy_sha,evidence,signature,reader,clock)
    proposed=candidate_proof(*args)
    with _locked(root/"connected-session.lock"),_locked(root/"update.lock"):
        journal=_ExistingJournal(root,key,host,clock);state=journal.state()
        _check(state["current"] is not None and state["pending"] is None and not state["blocked"])
        raw=private_read(root,"state.json",8192)
        current,manifest=journal._existing(state["current"]);_pins(manifest,V3_TARGET)
        _check({r["id"]:r["source_commit"] for r in manifest["artifacts"]}==V3_COMMITS)
        source=verify_committed(root,cache,key,host,current,anchor,recovery_evidence,clock=clock)
        _check(source["committed"] and not source["pending"] and source["selected_manifest_sha256"]==expected_current
               and proposed["sequence"]>state["highwater"])
        verify_successor(manifest,proposed)
        row=next(r for r in proposed["artifacts"] if r["id"]=="owner-service")
        # No owning database is opened by the proposed owner artifact.
        # Only its exact synthetic doctor is run with a fresh private config.
        with TemporaryDirectory(prefix="lfc-owner-successor-doctor-",dir="/tmp") as td:
            conf=Path(td)/"test.json";write_new(conf,CONFIG)
            result=run([sys.executable,"-E",str(candidate/row["name"]),"--foundation-candidate",str(candidate),
                        "--config",str(conf),"doctor"],capture_output=True,check=True,timeout=45)
            doctor=json.loads(result.stdout)
            _check(doctor["service"]=="LFC-Thor-Master-Control-Panel" and doctor["version"]=="0.1.0-dev.37"
                   and doctor["foundation_version"]=="0.1.0-dev.65" and doctor["ready"] is True and doctor["profile"]=="test")
        _check(candidate_proof(*args)==proposed)
        _check(verify_committed(root,cache,key,host,current,anchor,recovery_evidence,clock=clock)==source
               and journal.state()==state and private_read(root,"state.json",8192)==raw)
        return {"profile":"test","status":"reviewed-owner-successor-preview","current_manifest_sha256":expected_current,
                "candidate_manifest_sha256":expected_target,"source_continuity_sha256":source["selected_continuity"],
                "current_sequence":manifest["sequence"],"candidate_sequence":proposed["sequence"],
                "owning_stores_unchanged":True,"schema_transition":False,"activation_authorized":False,"staged":False}


def preview_cached(root,cache,expected_current,anchor,recovery_evidence,expected_target,*,p256,p256_sha,policy,policy_sha,reader):
    """Fetch only this independently reviewed successor into the normal private cache."""
    from .recovery_candidate_delivery import _complete_candidate
    with _complete_candidate(cache,expected_target,p256=p256,p256_sha=p256_sha,policy=policy,policy_sha=policy_sha,
                             reader=reader,pins=PINS,commits=COMMITS,verify_candidate=candidate_proof) as (candidate,evidence,signature):
        report=preview(root,cache.root,cache.key,cache.host,candidate,expected_current,anchor,recovery_evidence,expected_target,
                       p256=p256,p256_sha=p256_sha,policy=policy,policy_sha=policy_sha,evidence=evidence,
                       signature=signature,reader=reader,clock=cache.clock)
        return {**report,"delivery_verified":True,"delivery_manifest_sha256":expected_target}
