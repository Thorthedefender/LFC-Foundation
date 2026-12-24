"""Only exact Owner37→Owner38 continuation on the original verified v3 generation.

A distinct authenticated record binds the independently selected predecessor
and its original one-step link. No generic chains, omitted predecessor,
new database generation, fallback, or implicit activation are permitted.
"""
from hashlib import sha256
from pathlib import Path
import hmac

from lfc_foundation.ecosystem.engine import protected_dir,write_new,sync_dir
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.values import encode_canonical,decode_canonical
from .operator_status import _root
from .persistent_runtime import private_read
from .generation_validation import _sha
from .credential_migration_preview import _pins
from .reviewed_adapter import verify_successor
from .connected_runtime import connected_arguments
from .recovery_owner_successor_links import need,_key,_read37,exact37,_resolve37,_digest
from .recovery_owner38_preview import PINS,COMMITS

DOMAIN=b"LFC TEST exact Owner37 to Owner38 v3 continuation v1\x00"


def exact38(manifest):
    try:
        _pins(manifest,PINS)
        return {r["id"]:r["source_commit"] for r in manifest["artifacts"]}==COMMITS
    except (KeyError,TypeError,ValueError,ReleaseError):return False


def _common(root,journal,target,anchor_evidence,recovery_evidence,binding):
    need(all(_sha(x) for x in (anchor_evidence,recovery_evidence,binding)))
    need(sha256(private_read(root,"host-binding.json",4096)).hexdigest()==binding)
    path,manifest=journal._existing(Path(target).name);need(path==Path(target).absolute() and exact38(manifest))
    digest,_=connected_arguments(path)
    return path,manifest,digest


def _link_key(root,prior,anchor_evidence,recovery_evidence,binding):
    generation,key=_key(root,prior["anchor"],prior["anchor_manifest"],anchor_evidence,recovery_evidence,binding)
    need(generation==prior["generation"])
    return hmac.digest(key,DOMAIN,"sha256")


def _row(target,digest,prior,anchor_evidence,recovery_evidence,binding,continuity):
    return {"schema_version":1,"profile":"test","transition":"exact-owner37-owner38-same-v3",
            "target_release":target.name,"target_manifest_sha256":digest,"host_binding_sha256":binding,
            "credential_anchor_evidence_sha256":anchor_evidence,"recovery_generation_evidence_sha256":recovery_evidence,
            "anchor_release":prior["anchor"].name,"anchor_manifest_sha256":_digest(prior["anchor"]),
            "predecessor_release":prior["target"].name,"predecessor_manifest_sha256":_digest(prior["target"]),
            "predecessor_link_sha256":prior["link_sha256"],"generation_id":prior["generation"].name,"source_continuity":continuity}


def resolve38(root,journal,target,anchor_evidence,recovery_evidence,binding,*,pending):
    target,manifest,digest=_common(root,journal,target,anchor_evidence,recovery_evidence,binding)
    state=journal.state();p=state["pending"]
    need(not state["blocked"] and state["current"] is not None)
    if pending:need(p is not None and p["candidate"]==target.name and p["previous"]==state["current"] and state["highwater"]==manifest["sequence"])
    else:need(state["current"]==target.name and (p is None or p["previous"]==target.name))
    directory=_root(root/"recovery-owner38-links")
    raw=private_read(directory,target.name+".json",8192);sealed=decode_canonical(raw)
    need(type(sealed) is dict and set(sealed)=={"record","tag"} and type(sealed["record"]) is dict and _sha(sealed["tag"]))
    row=sealed["record"]
    need(type(row.get("predecessor_release")) is str and type(row.get("schema_version")) is int and _sha(row.get("source_continuity")))
    predecessor,old=journal._existing(row["predecessor_release"]);need(exact37(old))
    prior=_read37(root,journal,predecessor,anchor_evidence,recovery_evidence,binding)
    need(row==_row(target,digest,prior,anchor_evidence,recovery_evidence,binding,row["source_continuity"]))
    need(manifest["sequence"]>old["sequence"]);verify_successor(old,manifest)
    key=_link_key(root,prior,anchor_evidence,recovery_evidence,binding)
    need(hmac.compare_digest(sealed["tag"],hmac.digest(key,encode_canonical(row),"sha256").hex()))
    if pending:need(state["current"]==predecessor.name and p["continuity"]==row["source_continuity"])
    need(journal.state()==state and private_read(directory,target.name+".json",8192)==raw
         and _read37(root,journal,predecessor,anchor_evidence,recovery_evidence,binding)==prior)
    return {"anchor":prior["anchor"],"anchor_manifest":prior["anchor_manifest"],"generation":prior["generation"],"target":target,"manifest":manifest,
            "predecessor":predecessor,"predecessor_link_sha256":prior["link_sha256"],"source_continuity":row["source_continuity"],"link_sha256":sha256(raw).hexdigest()}


def publish38(root,journal,current,target,source,anchor_evidence,recovery_evidence,binding):
    target,manifest,digest=_common(root,journal,target,anchor_evidence,recovery_evidence,binding)
    state=journal.state();p=state["pending"]
    need(not state["blocked"] and p is not None and p["candidate"]==target.name and p["previous"]==state["current"]
         and p["continuity"]==source["selected_continuity"] and state["highwater"]==manifest["sequence"])
    predecessor,old=journal._existing(state["current"]);need(exact37(old) and predecessor==Path(current).absolute())
    prior=_resolve37(root,journal,predecessor,anchor_evidence,recovery_evidence,binding,pending=False)
    need(source["committed"] and source["pending"] and source["anchor_release"]==prior["anchor"] and source["generation"]==prior["generation"]
         and source["selected_manifest_sha256"]==_digest(predecessor) and source["source_anchor_evidence"]==anchor_evidence
         and source["evidence_sha256"]==recovery_evidence and manifest["sequence"]>old["sequence"])
    verify_successor(old,manifest)
    key=_link_key(root,prior,anchor_evidence,recovery_evidence,binding)
    row=_row(target,digest,prior,anchor_evidence,recovery_evidence,binding,p["continuity"])
    directory=root/"recovery-owner38-links";protected_dir(directory);directory=_root(directory);sync_dir(root)
    write_new(directory/(target.name+".json"),encode_canonical({"record":row,"tag":hmac.digest(key,encode_canonical(row),"sha256").hex()}));sync_dir(directory)
    need(journal.state()==state)
    return resolve38(root,journal,target,anchor_evidence,recovery_evidence,binding,pending=True)
