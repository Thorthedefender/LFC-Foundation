"""Reverify exact staged TEST credential generation, never select or activate."""
from time import time

from lfc_foundation.values import decode_canonical,encode_canonical
from .connected_runtime import connected_arguments
from .credential_migration_preview import _candidate,_pins,REVIEWED_SOURCE
from .generation_validation import _require,_sha,_hash,_projection,_retained_source
from .local_bootstrap import require_no_local_bootstrap
from .migration_generation import store_state
from .migration_preview import _snapshot
from .operator_status import _binding,_ExistingJournal,_locked,_root
from .persistent_runtime import CONFIG,private_read
from .reviewed_adapter import SELECTOR,verify_successor
from lfc_foundation.ecosystem.bench import SERVICES

STORES={store:owner for owner,_,store in SERVICES.values() if store}


def _source_kind(source,old):
    digest,args=connected_arguments(source)
    if args[1]=="round2-role":
        return digest,True
    _require(args[1]==SELECTOR)
    _pins(old,REVIEWED_SOURCE)
    return digest,False


def verify_inert(root,cache,key,host,target,expected_evidence,*,clock=time):
    """Caller holds session and update locks. Includes exact pending candidate."""
    return _verify(root,cache,key,host,target,expected_evidence,clock=clock,committed=False)


def verify_committed(root,cache,key,host,target,expected_evidence,*,clock=time):
    """Reopen exactly the committed target; source stays frozen, target writes may evolve."""
    return _verify(root,cache,key,host,target,expected_evidence,clock=clock,committed=True)


def verify_retained_for_recovery(root,cache,key,host,source,anchor_evidence,recovery_release,recovery_evidence,*,clock=time):
    """Read the frozen v2 lineage only behind an exact independently reviewed v3 journal current."""
    return _verify(root,cache,key,host,source,anchor_evidence,clock=clock,committed=True,
                   retained=(recovery_release,recovery_evidence))


def _retained_recovery(root,journal,state,current,current_manifest,selected,selected_digest,anchor,retained,binding_raw):
    # This path cannot make an old provider current, and is not exposed by
    # verify_committed. Only the exact v3 journal-current can admit its frozen
    # predecessor lineage, with independent v3 evidence and all source pins.
    from .recovery_generation_stage import V3_TARGET,V3_COMMITS,TRANSITION,SOURCE,_name
    target,evidence_sha=retained
    pending=state["pending"]
    target=_root(target)
    if target!=current:
        # The only retained v3 exception is an authenticated exact owner-only
        # continuation selected by the ordinary journal, never an arbitrary
        # older provider or a different generation.
        from .recovery_owner_successor_links import resolve
        linked=resolve(root,journal,current,anchor,evidence_sha,_hash(binding_raw),pending=False)
        _require(linked["anchor"]==target)
        current,current_manifest=linked["anchor"],linked["anchor_manifest"]
    _require(target==current and _sha(evidence_sha)
             and (pending is None or pending["previous"]==state["current"]
                  and pending["candidate"]!=state["current"]))
    _pins(current_manifest,V3_TARGET)
    _require({r["id"]:r["source_commit"] for r in current_manifest["artifacts"]}==V3_COMMITS)
    target_digest,_=connected_arguments(current)
    generation=_root(_root(root/"generations")/_name(current_manifest))
    raw=private_read(generation,"generation-evidence.json",8192)
    _require(_hash(raw)==evidence_sha)
    row=decode_canonical(raw)
    _require(type(row) is dict and row.get("schema_version")==3 and row.get("profile")=="test"
             and row.get("transition")==TRANSITION and row.get("activation_authorized") is False
             and row.get("generation_id")==generation.name and row.get("target_manifest_sha256")==target_digest
             and row.get("source_manifest_sha256")==selected_digest and row.get("credential_anchor_evidence_sha256")==anchor
             and row.get("host_binding_sha256")==_hash(binding_raw))
    source,manifest=_retained_source(journal,selected_digest)
    _require(source==selected and manifest["sequence"]<current_manifest["sequence"])
    _pins(manifest,SOURCE)
    _require(set(r["id"] for r in manifest["artifacts"])==set(SOURCE))
    return manifest,row


def _verify(root,cache,key,host,target,expected_evidence,*,clock,committed,retained=None):
    _require(type(key) is bytes and len(key)==32 and _sha(expected_evidence))
    root,cache,target=_root(root),_root(cache),_root(target)
    require_no_local_bootstrap(root)
    _binding(root,cache,key,host)
    journal=_ExistingJournal(root,key,host,clock);state_raw=private_read(root,"state.json",8192);state=journal.state()
    _require(state["current"] is not None and not state["blocked"])
    current,current_manifest=journal._existing(state["current"])
    binding_raw=private_read(root,"host-binding.json",4096);binding=decode_canonical(binding_raw)
    initial,_=_retained_source(journal,binding["bootstrap_manifest_sha256"])
    _,initial_args=connected_arguments(initial)
    _require(initial_args[1] in ("round2-role",SELECTOR))
    selected=target;selected_digest,_=connected_arguments(selected)
    pending=state["pending"];lineage=None
    if committed:
        _require(state["highwater"]>=current_manifest["sequence"])
        if retained is None:
            _require(current==selected)
            selected_manifest=current_manifest
        else:
            selected_manifest,recovery_row=_retained_recovery(root,journal,state,current,current_manifest,selected,
                                                               selected_digest,expected_evidence,retained,binding_raw)
        from .credential_generation_links import resolve_anchor
        lineage=resolve_anchor(root,journal,selected,expected_evidence,_hash(binding_raw))
        target=lineage["anchor"]
        target_digest,_=connected_arguments(target)
        candidate=_candidate(target,key,host,target_digest,known_good=True)
        _require(candidate==lineage["anchor_manifest"] and lineage["selected_manifest"]==selected_manifest)
    else:
        target_digest=selected_digest
        candidate=_candidate(target,key,host,target_digest)
        name=journal._name(candidate)
        if pending is None:_require(candidate["sequence"]>state["highwater"])
        else:_require(pending["candidate"]==name and pending["previous"]==state["current"]
                      and state["highwater"]==candidate["sequence"] and target==journal._dir(name))
    gen_id=f"g-{candidate['sequence']:010d}-{candidate['release_id']}"
    generation=_root(_root(root/"generations")/gen_id)
    evidence_raw=private_read(generation,"generation-evidence.json",8192)
    _require(_hash(evidence_raw)==expected_evidence)
    evidence=decode_canonical(evidence_raw)
    if committed:
        _require(type(evidence) is dict and _sha(evidence.get("source_manifest_sha256")))
        previous,old=_retained_source(journal,evidence["source_manifest_sha256"])
    else:previous,old=current,current_manifest
    source_digest,reg_changed=_source_kind(previous,old)
    verify_successor(old,candidate);_require(candidate["sequence"]>old["sequence"])
    expected={"schema_version":2,"profile":"test","generation_id":gen_id,
              "transition":"credential-schema-18-13","source_manifest_sha256":source_digest,
              "target_manifest_sha256":target_digest,"host_binding_sha256":_hash(binding_raw),"activation_authorized":False}
    _require(type(evidence) is dict and set(evidence)==set(expected)|{"source_stores","target_stores","source_backup_key_sha256","target_backup_key_sha256"}
             and type(evidence["schema_version"]) is int and evidence["activation_authorized"] is False
             and all(evidence[k]==v for k,v in expected.items()))
    original,staged=(_projection(evidence[name]) for name in ("source_stores","target_stores"))
    _require(original["staff"]["schema_sha256"]!=staged["staff"]["schema_sha256"]
             and original["staff"]["store_sha256"]!=staged["staff"]["store_sha256"]
             and original["website"]==staged["website"])
    if reg_changed:
        _require(original["reg"]["schema_sha256"]!=staged["reg"]["schema_sha256"] and original["reg"]["store_sha256"]!=staged["reg"]["store_sha256"])
    else:_require(original["reg"]==staged["reg"])
    source_root=_root(binding["runtime_root"])
    old_marker=private_read(source_root,"runtime-marker.json",2048)
    new_marker=private_read(generation,"runtime-marker.json",2048)
    expected_schemas={name:row["schema_sha256"] for name,row in staged.items()}
    decoded_marker=decode_canonical(new_marker)
    _require(type(decoded_marker) is dict and type(decoded_marker.get("schema_version")) is int and
             decoded_marker=={"schema_version":1,"profile":"test","bootstrap_manifest_sha256":target_digest,
                              "host_binding_sha256":_hash(binding_raw),"schemas":expected_schemas})
    _require(decode_canonical(old_marker)["schemas"]=={name:row["schema_sha256"] for name,row in original.items()})
    old_key=private_read(source_root,"backup-key.bin",32);new_key=private_read(generation,"backup-key.bin",32)
    _require(len(old_key)==len(new_key)==32 and old_key!=new_key and _hash(old_key)==evidence["source_backup_key_sha256"]
             and _hash(new_key)==evidence["target_backup_key_sha256"])
    backups=_root(generation/"backups")
    if not committed:_require(not any(backups.iterdir()))
    _require(all(private_read(path,"test-config.json",1024)==CONFIG for path in (source_root,generation)))
    for path,projection in ((source_root,original),(generation,staged)):
        schemas={name:row["schema_sha256"] for name,row in projection.items()}
        images={name:_snapshot(path,name,owner,schemas[name]) for name,owner in STORES.items()}
        actual=store_state(images,schemas)
        if path==source_root or not committed:_require(actual==projection)
        if path==generation:selected_continuity=_hash(encode_canonical({name:[row["schema_sha256"],row["store_sha256"]] for name,row in actual.items()}))
    continuity=_hash(encode_canonical({name:[row["schema_sha256"],row["store_sha256"]] for name,row in original.items()}))
    if pending is not None and not committed:_require(pending["continuity"]==continuity)
    _require(private_read(root,"state.json",8192)==state_raw and private_read(root,"host-binding.json",4096)==binding_raw
             and private_read(source_root,"runtime-marker.json",2048)==old_marker and private_read(generation,"runtime-marker.json",2048)==new_marker
             and private_read(generation,"generation-evidence.json",8192)==evidence_raw and private_read(source_root,"backup-key.bin",32)==old_key
             and private_read(generation,"backup-key.bin",32)==new_key and (committed or not any(backups.iterdir()))
             and journal._existing(journal._name(old))==(previous,old)
             and journal._existing(state["current"])==(current,current_manifest)
             and _candidate(target,key,host,target_digest,known_good=committed)==candidate)
    if committed:
        _require(resolve_anchor(root,journal,selected,expected_evidence,_hash(binding_raw))==lineage)
        if retained is not None:
            # Frozen v2 data, key custody and exact anchor match the v3
            # independently reviewed evidence. Recheck the live current too.
            _require(recovery_row.get("source_generation_id")==generation.name
                     and recovery_row.get("source_continuity_sha256")==selected_continuity
                     and recovery_row.get("source_backup_key_sha256")==_hash(new_key)
                     and recovery_row.get("credential_anchor_manifest_sha256")==target_digest)
            _require(_retained_recovery(root,journal,state,current,current_manifest,selected,selected_digest,
                                         expected_evidence,retained,binding_raw)==(selected_manifest,recovery_row))
    require_no_local_bootstrap(root)
    return {"generation":generation,"source_runtime":source_root,"source_continuity":continuity,
            "source_manifest_sha256":source_digest,"target_manifest_sha256":target_digest,
            "evidence_sha256":expected_evidence,"pending":pending is not None,"committed":committed,"target_stores":staged,
            "selected_continuity":selected_continuity,"anchor_release":target,"selected_manifest_sha256":selected_digest}


def status(root,cache,key,host,target,expected_evidence):
    root,cache=_root(root),_root(cache)
    with _locked(root/"connected-session.lock"),_locked(root/"update.lock"):
        proof=verify_inert(root,cache,key,host,target,expected_evidence)
        _require(not proof["pending"])
        return {"profile":"test","status":"verified-inert-credential-generation",
                "generation_id":proof["generation"].name,"source_manifest_sha256":proof["source_manifest_sha256"],
                "target_manifest_sha256":proof["target_manifest_sha256"],"generation_evidence_sha256":proof["evidence_sha256"],
                "target_stores":proof["target_stores"],"activation_authorized":False}
