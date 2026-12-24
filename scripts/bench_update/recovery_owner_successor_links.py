"""Single exact TEST owner successor link on the independently reviewed v3 generation.

An authenticated immutable link is inert until the ordinary signed/CI/health
journal commits its exact target. No schema change, generic chain, or fallback.
"""
from hashlib import sha256
from pathlib import Path
import hmac

from lfc_foundation.ecosystem.engine import protected_dir,write_new,sync_dir
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST,ReleaseError
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import decode_canonical,encode_canonical
from .operator_status import _root
from .persistent_runtime import private_read
from .generation_validation import _sha
from .recovery_generation_stage import V3_TARGET,V3_COMMITS,_name,TRANSITION
from .credential_migration_preview import _pins
from .reviewed_adapter import verify_successor
from .connected_runtime import connected_arguments

DOMAIN=b"LFC TEST exact v3 owner successor integrity v1\x00"

def need(ok):
    if not ok:raise ReleaseError("Exact recovery owner successor link denied")

def exact37(manifest):
    from .recovery_owner_successor_preview import PINS,COMMITS
    try:
        _pins(manifest,PINS)
        return {r["id"]:r["source_commit"] for r in manifest["artifacts"]}==COMMITS
    except (KeyError,TypeError,ValueError,ReleaseError):return False

def exact(manifest):
    from .recovery_owner38_links import exact38
    return exact37(manifest) or exact38(manifest)

def _anchor(manifest):
    _pins(manifest,V3_TARGET)
    need({r["id"]:r["source_commit"] for r in manifest["artifacts"]}==V3_COMMITS)

def _digest(path):
    return sha256(read_artifact(path,"manifest.json",MAX_MANIFEST)).hexdigest()

def _key(root,anchor_release,manifest,anchor_evidence,recovery_evidence,binding):
    _anchor(manifest)
    generation=_root(_root(root/"generations")/_name(manifest))
    raw=private_read(generation,"generation-evidence.json",8192);need(sha256(raw).hexdigest()==recovery_evidence)
    row=decode_canonical(raw)
    need(type(row) is dict and row.get("schema_version")==3 and row.get("profile")=="test"
         and row.get("transition")==TRANSITION and row.get("activation_authorized") is False
         and row.get("generation_id")==generation.name and row.get("target_manifest_sha256")==_digest(anchor_release)
         and row.get("credential_anchor_evidence_sha256")==anchor_evidence and row.get("host_binding_sha256")==binding)
    backup=private_read(generation,"backup-key.bin",32)
    need(len(backup)==32 and sha256(backup).hexdigest()==row.get("target_backup_key_sha256"))
    return generation,hmac.digest(backup,DOMAIN,"sha256")

def _common(root,journal,target,anchor_evidence,recovery_evidence,binding):
    need(all(_sha(x) for x in (anchor_evidence,recovery_evidence,binding)))
    need(sha256(private_read(root,"host-binding.json",4096)).hexdigest()==binding)
    path,manifest=journal._existing(Path(target).name);need(path==Path(target).absolute() and exact37(manifest))
    digest,_=connected_arguments(path)
    return path,manifest,digest

def _read37(root,journal,target,anchor_evidence,recovery_evidence,binding):
    """Read immutable exact v3→Owner37 evidence; not independent selection authority."""
    target,manifest,digest=_common(root,journal,target,anchor_evidence,recovery_evidence,binding)
    directory=_root(root/"recovery-owner-successor-links")
    raw=private_read(directory,target.name+".json",8192);sealed=decode_canonical(raw)
    need(type(sealed) is dict and set(sealed)=={"record","tag"} and type(sealed["record"]) is dict and _sha(sealed["tag"]))
    row=sealed["record"]
    fixed={"schema_version":1,"profile":"test","transition":"exact-owner37-same-v3",
           "target_release":target.name,"target_manifest_sha256":digest,"host_binding_sha256":binding,
           "credential_anchor_evidence_sha256":anchor_evidence,"recovery_generation_evidence_sha256":recovery_evidence}
    need(set(row)==set(fixed)|{"anchor_release","anchor_manifest_sha256","generation_id","source_continuity"}
         and all(row[k]==v for k,v in fixed.items()) and type(row["schema_version"]) is int
         and _sha(row["anchor_manifest_sha256"]) and _sha(row["source_continuity"]))
    anchor,old=journal._existing(row["anchor_release"]);_anchor(old)
    need(_digest(anchor)==row["anchor_manifest_sha256"] and manifest["sequence"]>old["sequence"])
    verify_successor(old,manifest)
    generation,key=_key(root,anchor,old,anchor_evidence,recovery_evidence,binding)
    need(row["generation_id"]==generation.name and hmac.compare_digest(sealed["tag"],hmac.digest(key,encode_canonical(row),"sha256").hex()))
    need(private_read(directory,target.name+".json",8192)==raw)
    return {"anchor":anchor,"anchor_manifest":old,"generation":generation,"target":target,"manifest":manifest,
            "source_continuity":row["source_continuity"],"link_sha256":sha256(raw).hexdigest()}

def _resolve37(root,journal,target,anchor_evidence,recovery_evidence,binding,*,pending):
    """Read and authenticate the exact one-step link for journal current/pending."""
    link=_read37(root,journal,target,anchor_evidence,recovery_evidence,binding)
    target,manifest=link["target"],link["manifest"]
    state=journal.state();p=state["pending"]
    need(not state["blocked"] and state["current"] is not None)
    if pending:
        need(p is not None and p["candidate"]==target.name and p["previous"]==state["current"]
             and state["highwater"]==manifest["sequence"])
    else:
        need(state["current"]==target.name and (p is None or p["previous"]==target.name))
    if pending:need(state["current"]==link["anchor"].name and p["continuity"]==link["source_continuity"])
    need(journal.state()==state and _read37(root,journal,target,anchor_evidence,recovery_evidence,binding)==link)
    return link

def resolve(root,journal,target,anchor_evidence,recovery_evidence,binding,*,pending):
    from .recovery_owner38_links import exact38,resolve38
    path,manifest=journal._existing(Path(target).name);need(path==Path(target).absolute())
    if exact38(manifest):return resolve38(root,journal,target,anchor_evidence,recovery_evidence,binding,pending=pending)
    return _resolve37(root,journal,target,anchor_evidence,recovery_evidence,binding,pending=pending)

def publish(root,journal,current,target,source,anchor_evidence,recovery_evidence,binding):
    """Exclusive inert record only under the existing pending update locks."""
    target,manifest,digest=_common(root,journal,target,anchor_evidence,recovery_evidence,binding)
    state=journal.state();p=state["pending"]
    need(not state["blocked"] and p is not None and p["candidate"]==target.name and p["previous"]==state["current"]
         and p["continuity"]==source["selected_continuity"] and state["highwater"]==manifest["sequence"])
    anchor,old=journal._existing(state["current"]);_anchor(old)
    need(anchor==Path(current).absolute() and source["committed"] and source["pending"]
         and source["anchor_release"]==anchor and source["selected_manifest_sha256"]==_digest(anchor)
         and source["source_anchor_evidence"]==anchor_evidence and source["evidence_sha256"]==recovery_evidence
         and manifest["sequence"]>old["sequence"])
    verify_successor(old,manifest)
    generation,key=_key(root,anchor,old,anchor_evidence,recovery_evidence,binding)
    need(generation==source["generation"])
    row={"schema_version":1,"profile":"test","transition":"exact-owner37-same-v3","target_release":target.name,
         "target_manifest_sha256":digest,"host_binding_sha256":binding,"credential_anchor_evidence_sha256":anchor_evidence,
         "recovery_generation_evidence_sha256":recovery_evidence,"anchor_release":anchor.name,
         "anchor_manifest_sha256":_digest(anchor),"generation_id":generation.name,"source_continuity":p["continuity"]}
    directory=root/"recovery-owner-successor-links";protected_dir(directory);directory=_root(directory);sync_dir(root)
    raw=encode_canonical({"record":row,"tag":hmac.digest(key,encode_canonical(row),"sha256").hex()})
    write_new(directory/(target.name+".json"),raw);sync_dir(directory)
    need(journal.state()==state)
    return resolve(root,journal,target,anchor_evidence,recovery_evidence,binding,pending=True)
