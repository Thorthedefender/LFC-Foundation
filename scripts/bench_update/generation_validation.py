"""Host-local verification of a reviewed inert TEST data generation."""
from hashlib import sha256
import re
from time import time

from lfc_foundation.ecosystem.bench import SERVICES
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.values import decode_canonical, encode_canonical
from .connected_runtime import connected_arguments
from .migration_generation import store_state
from .local_bootstrap import require_no_local_bootstrap
from .migration_preview import _candidate, _snapshot
from .operator_status import _binding, _ExistingJournal, _root
from .persistent_runtime import CONFIG, private_read

_HASH = re.compile(r"[a-f0-9]{64}")
_STORES = {store: owner for owner,_,store in SERVICES.values() if store}


def _hash(raw):
    return sha256(raw).hexdigest()


def _require(condition):
    if not condition:
        raise ReleaseError("Exact inert test generation review denied")


def _sha(value):
    return type(value) is str and _HASH.fullmatch(value) is not None


def _projection(value):
    _require(type(value) is dict and set(value)==set(_STORES))
    for row in value.values():
        _require(type(row) is dict and set(row)=={"store_sha256","schema_sha256"}
                 and all(_sha(d) for d in row.values()))
    return value


def _retained_source(journal, expected):
    """Resolve the exact signed predecessor from bounded immutable releases."""
    _require(_sha(expected))
    from lfc_foundation.ecosystem.manifest import MAX_MANIFEST
    from lfc_foundation.release.artifacts import read_artifact
    matches=[]
    for count,path in enumerate(journal.releases.iterdir(),1):
        _require(count<=256)
        if not re.fullmatch(r"r-[0-9]{10}-[a-f0-9-]{36}",path.name):
            continue
        path=journal._dir(path.name)
        if _hash(read_artifact(path,"manifest.json",MAX_MANIFEST))==expected:
            matches.append(journal._existing(path.name))
    _require(len(matches)==1)
    return matches[0]


def verify_inert_generation(root,cache,key,host,target,expected_evidence,*,clock=time):
    """Caller holds exclusive session/update locks; no activation or writes."""
    return _verify(root,cache,key,host,target,expected_evidence,clock=clock,committed=False)


def verify_committed_generation(root,cache,key,host,target,expected_evidence,*,clock=time):
    """Reopen only the journal's exact committed role generation.

    The reviewed predecessor and its frozen data remain intact. The selected
    generation's schemas, store identity, integrity, config and key remain
    bound, but committed stores and backup contents may legitimately evolve.
    No evidence alone authorizes selection, and no second pointer is kept.
    Caller holds the normal exclusive session/update locks.
    """
    return _verify(root,cache,key,host,target,expected_evidence,clock=clock,committed=True)


def _verify(root,cache,key,host,target,expected_evidence,*,clock,committed):
    _require(type(key) is bytes and len(key)==32 and _sha(expected_evidence))
    root,cache,target=_root(root),_root(cache),_root(target)
    require_no_local_bootstrap(root)
    _binding(root,cache,key,host)
    journal=_ExistingJournal(root,key,host,clock)
    state_raw=private_read(root,"state.json",8192)
    state=journal.state()
    _require(state["current"] is not None and not state["blocked"])
    selected=target
    selected_digest,args=connected_arguments(selected)
    _require(args[1]=="round2-role")
    pending=state["pending"]
    binding_raw=private_read(root,"host-binding.json",4096)
    binding_sha=_hash(binding_raw)
    lineage=None
    if committed:
        actual,selected_manifest=journal._existing(state["current"])
        _require(actual==selected and state["highwater"]>=selected_manifest["sequence"])
        from .generation_links import resolve_anchor
        lineage=resolve_anchor(root,journal,selected,expected_evidence,binding_sha)
        target,candidate=lineage["anchor"],lineage["anchor_manifest"]
        target_digest,args=connected_arguments(target)
        _require(args[1]=="round2-role")
    else:
        target_digest=selected_digest
        candidate=_candidate(target,key,host,target_digest)
        name=journal._name(candidate)
        if pending is None:
            _require(candidate["sequence"]>state["highwater"])
        else:
            _require(pending["candidate"]==name and pending["previous"]==state["current"]
                     and state["highwater"]==candidate["sequence"]
                     and target==journal._dir(name))
    generation_id=f"g-{candidate['sequence']:010d}-{candidate['release_id']}"
    generation=_root(_root(root/"generations")/generation_id)
    evidence_raw=private_read(generation,"generation-evidence.json",8192)
    _require(_hash(evidence_raw)==expected_evidence)
    evidence=decode_canonical(evidence_raw)
    _require(type(evidence) is dict)
    if committed:
        source,old=_retained_source(journal,evidence.get("source_manifest_sha256"))
    else:
        source,old=journal._existing(state["current"])
    old_digest,args=connected_arguments(source)
    _require(args[1]=="round2-department" and candidate["sequence"]>old["sequence"])
    expected={"schema_version":1,"profile":"test","generation_id":generation_id,
              "source_manifest_sha256":old_digest,"target_manifest_sha256":target_digest,
              "host_binding_sha256":binding_sha,"activation_authorized":False}
    _require(type(evidence) is dict and set(evidence)==set(expected)|{"source_stores","target_stores","source_backup_key_sha256","target_backup_key_sha256"}
             and type(evidence["schema_version"]) is int and evidence["activation_authorized"] is False
             and all(evidence[k]==v for k,v in expected.items()))
    original,staged=(_projection(evidence[name]) for name in ("source_stores","target_stores"))
    _require(original["staff"]["schema_sha256"]!=staged["staff"]["schema_sha256"]
             and original["staff"]["store_sha256"]!=staged["staff"]["store_sha256"]
             and all(original[name]==staged[name] for name in ("reg","website")))
    source_root=_root(decode_canonical(binding_raw)["runtime_root"])
    old_marker=private_read(source_root,"runtime-marker.json",2048)
    new_marker=private_read(generation,"runtime-marker.json",2048)
    expected_schemas={name:row["schema_sha256"] for name,row in staged.items()}
    decoded_marker=decode_canonical(new_marker)
    _require(type(decoded_marker) is dict and type(decoded_marker.get("schema_version")) is int and
             decoded_marker=={"schema_version":1,"profile":"test",
                "bootstrap_manifest_sha256":target_digest,"host_binding_sha256":binding_sha,
                "schemas":expected_schemas})
    _require(decode_canonical(old_marker)["schemas"]==
             {name:row["schema_sha256"] for name,row in original.items()})
    old_key=private_read(source_root,"backup-key.bin",32)
    new_key=private_read(generation,"backup-key.bin",32)
    _require(len(old_key)==len(new_key)==32 and old_key!=new_key and
             _hash(old_key)==evidence["source_backup_key_sha256"] and
             _hash(new_key)==evidence["target_backup_key_sha256"])
    backups=_root(generation/"backups")
    if not committed:_require(not any(backups.iterdir()))
    _require(all(private_read(path,"test-config.json",1024)==CONFIG for path in (source_root,generation)))
    for path,projection in ((source_root,original),(generation,staged)):
        schemas={name:row["schema_sha256"] for name,row in projection.items()}
        images={name:_snapshot(path,name,owner,schemas[name]) for name,owner in _STORES.items()}
        actual_projection=store_state(images,schemas)
        if path==source_root or not committed:
            _require(actual_projection==projection)
        if path==generation:
            selected_continuity=_hash(encode_canonical({name:[row["schema_sha256"],row["store_sha256"]]
                                                       for name,row in actual_projection.items()}))
    continuity=_hash(encode_canonical({name:[row["schema_sha256"],row["store_sha256"]]
                                       for name,row in original.items()}))
    if not committed and pending is not None:
        _require(pending["continuity"]==continuity)
    # All bound inputs still exact, not just a matching local evidence file.
    _require(private_read(root,"state.json",8192)==state_raw
             and private_read(root,"host-binding.json",4096)==binding_raw
             and private_read(source_root,"runtime-marker.json",2048)==old_marker
             and private_read(generation,"runtime-marker.json",2048)==new_marker
             and private_read(generation,"generation-evidence.json",8192)==evidence_raw
             and private_read(source_root,"backup-key.bin",32)==old_key
             and private_read(generation,"backup-key.bin",32)==new_key
             and (committed or not any(backups.iterdir()))
             and journal._existing(journal._name(old))==(source,old)
             and ((journal._existing(state["current"])==(selected,selected_manifest)
                   and resolve_anchor(root,journal,selected,expected_evidence,binding_sha)==lineage)
                  if committed else (journal._existing(state["current"])==(source,old)
                  and _candidate(target,key,host,target_digest)==candidate)))
    return {"generation":generation,"source_runtime":source_root,"source_continuity":continuity,
            "source_manifest_sha256":old_digest,"target_manifest_sha256":target_digest,
            "evidence_sha256":expected_evidence,"pending":pending is not None,"committed":committed,
            "anchor_release":target,"selected_manifest_sha256":selected_digest,
            "selected_continuity":selected_continuity}
