"""Exact read-only TEST Owner37→Owner38 successor review; no activation or generic chaining."""
from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import run
from time import time
import json,sys

from lfc_foundation.ecosystem.engine import write_new
from .credential_migration_preview import _pins
from .migration_preview import _check
from .operator_status import _ExistingJournal,_locked,_root
from .persistent_runtime import CONFIG,private_read
from .recovery_generation_validation import verify_committed
from .recovery_owner_successor_preview import PINS as OWNER37,COMMITS as OWNER37_COMMITS,_candidate_proof
from .reviewed_adapter import verify_successor

PINS={**OWNER37,
      "owner-service":("0.1.0-dev.38","0e486434afd7ac719ccb95d6b1f5b396e5096caf504896b2a96525f417da9332"),
      "owner-windows":("0.1.0-dev.24","19e4790e2d6407e073f63f5066f124d818c6d941fb93d427cb94227ed28d3cc1"),
      "owner-android":("0.1.0-dev.22","8261abacfd541ed7253f79fd8f8bc2aeb827005578aa0d65d04a29810c2bd6e8")}
COMMITS={**OWNER37_COMMITS,"owner-service":"2cb9a5c2b4e7345f3d8e8511d187b686edc7ab9e",
         "owner-windows":"9c816b389b52507e1818bda4835bd29914e7c071","owner-android":"9c816b389b52507e1818bda4835bd29914e7c071"}


def candidate_proof(path,key,host,expected,p256,p256_sha,policy,policy_sha,evidence,signature,reader,clock):
    return _candidate_proof(path,key,host,expected,p256,p256_sha,policy,policy_sha,evidence,signature,reader,clock,PINS,COMMITS)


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
        current,manifest=journal._existing(state["current"]);_pins(manifest,OWNER37)
        _check({r["id"]:r["source_commit"] for r in manifest["artifacts"]}==OWNER37_COMMITS)
        source=verify_committed(root,cache,key,host,current,anchor,recovery_evidence,clock=clock)
        _check(source["committed"] and not source["pending"] and source["selected_manifest_sha256"]==expected_current
               and source["anchor_release"]!=current and proposed["sequence"]>state["highwater"])
        verify_successor(manifest,proposed)
        row=next(r for r in proposed["artifacts"] if r["id"]=="owner-service")
        with TemporaryDirectory(prefix="lfc-owner38-preview-doctor-",dir="/tmp") as td:
            conf=Path(td)/"test.json";write_new(conf,CONFIG)
            result=run([sys.executable,"-E",str(candidate/row["name"]),"--foundation-candidate",str(candidate),
                        "--config",str(conf),"doctor"],capture_output=True,check=True,timeout=45)
            doc=json.loads(result.stdout)
            _check(doc["service"]=="LFC-Thor-Master-Control-Panel" and doc["version"]=="0.1.0-dev.38"
                   and doc["foundation_version"]=="0.1.0-dev.65" and doc["ready"] is True and doc["profile"]=="test")
        _check(candidate_proof(*args)==proposed and verify_committed(root,cache,key,host,current,anchor,recovery_evidence,clock=clock)==source
               and journal.state()==state and private_read(root,"state.json",8192)==raw)
        return {"profile":"test","status":"reviewed-owner38-successor-preview","current_manifest_sha256":expected_current,
                "candidate_manifest_sha256":expected_target,"source_continuity_sha256":source["selected_continuity"],
                "current_sequence":manifest["sequence"],"candidate_sequence":proposed["sequence"],
                "owning_stores_unchanged":True,"schema_transition":False,"activation_authorized":False,"staged":False}


def preview_cached(root,cache,expected_current,anchor,recovery_evidence,expected_target,*,p256,p256_sha,policy,policy_sha,reader):
    from .recovery_candidate_delivery import _complete_candidate
    with _complete_candidate(cache,expected_target,p256=p256,p256_sha=p256_sha,policy=policy,policy_sha=policy_sha,
                             reader=reader,pins=PINS,commits=COMMITS,verify_candidate=candidate_proof) as (candidate,evidence,signature):
        report=preview(root,cache.root,cache.key,cache.host,candidate,expected_current,anchor,recovery_evidence,expected_target,
                       p256=p256,p256_sha=p256_sha,policy=policy,policy_sha=policy_sha,evidence=evidence,signature=signature,reader=reader,clock=cache.clock)
        return {**report,"delivery_verified":True,"delivery_manifest_sha256":expected_target}
