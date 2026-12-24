"""Read-only exact v3 pending/committed TEST proof. Journal is the sole selector."""
from time import time
from lfc_foundation.ecosystem.compatibility import verify_service_runtime_pins
from lfc_foundation.values import decode_canonical,encode_canonical
from .credential_generation_validation import verify_committed as verify_v2,verify_retained_for_recovery
from .credential_migration_preview import _pins,_history
from .generation_validation import _projection,_retained_source,_sha
from .local_bootstrap import require_no_local_bootstrap
from .migration_generation import store_state
from .migration_preview import _check,_snapshot,_digest,_connect,_rows,_schema_rows
from .operator_status import _binding,_ExistingJournal,_root
from .persistent_runtime import CONFIG,private_read
from .recovery_generation_stage import V3_TARGET,V3_COMMITS,_name,_bound_values,_marker
from .recovery_migration_preview import SOURCE,STORES,STAFF_TABLES,REG_TABLES,_keys,_plan
from .connected_runtime import connected_arguments
from .reviewed_adapter import verify_successor


def verify_pending(root,cache,key,host,target,anchor,expected_evidence,*,clock=time):
    """Caller owns session and update locks; exact pending target only."""
    return _verify(root,cache,key,host,target,anchor,expected_evidence,"pending",clock)


def verify_committed(root,cache,key,host,target,anchor,expected_evidence,*,clock=time):
    """Caller owns normal host lease; exact committed generation only."""
    return _verify(root,cache,key,host,target,anchor,expected_evidence,"committed",clock)


def _verify(root,cache,key,host,target,anchor,expected_evidence,phase,clock):
    root,cache,target=map(_root,(root,cache,target))
    _check(type(key) is bytes and len(key)==32 and _sha(anchor) and _sha(expected_evidence))
    require_no_local_bootstrap(root);_binding(root,cache,key,host)
    journal=_ExistingJournal(root,key,host,clock);state=journal.state()
    saved=private_read(root,"state.json",8192)
    _check(state["current"] is not None and not state["blocked"])
    current,current_manifest=journal._existing(state["current"]);pending=state["pending"];linked=None;selected_digest=None
    if phase=="pending":
        _check(pending is not None and pending["previous"]==state["current"])
        release,manifest=journal._existing(pending["candidate"])
        _check(target==release and target!=current and manifest["sequence"]==state["highwater"])
    else:
        release,manifest=current,current_manifest;_check(target==release)
        _check(pending is None or pending["previous"]==state["current"])
        from .recovery_owner_successor_links import exact,resolve
        if exact(manifest):
            binding=_digest(private_read(root,"host-binding.json",4096))
            linked=resolve(root,journal,release,anchor,expected_evidence,binding,pending=False)
            selected_digest,_=connected_arguments(release)
            release,manifest=linked["anchor"],linked["anchor_manifest"]
    _pins(manifest,V3_TARGET)
    _check({r["id"]:r["source_commit"] for r in manifest["artifacts"]}==V3_COMMITS)
    digest,_=connected_arguments(release);verify_service_runtime_pins(release,manifest)
    gen=_root(_root(root/"generations")/_name(manifest))
    raw=private_read(gen,"generation-evidence.json",8192);_check(_digest(raw)==expected_evidence)
    row=decode_canonical(raw);_check(type(row) is dict)
    _check(row.get("target_manifest_sha256")==digest and row.get("credential_anchor_evidence_sha256")==anchor)
    if phase=="pending":
        old,old_manifest=current,current_manifest
        proof=verify_v2(root,cache,key,host,old,anchor,clock=clock)
        _check(proof["pending"] and proof["selected_continuity"]==pending["continuity"])
    else:
        old,old_manifest=_retained_source(journal,row.get("source_manifest_sha256"))
        proof=verify_retained_for_recovery(root,cache,key,host,old,anchor,release,expected_evidence,clock=clock)
    _pins(old_manifest,SOURCE)
    _check(set(r["id"] for r in old_manifest["artifacts"])==set(SOURCE) and proof["committed"])
    verify_successor(old_manifest,manifest);_check(manifest["sequence"]>old_manifest["sequence"])
    source=proof["generation"];oldkey=private_read(source,"backup-key.bin",32)
    _check(proof["selected_manifest_sha256"]==row.get("source_manifest_sha256") and len(oldkey)==32)
    bound=_bound_values(state,manifest,digest,anchor,proof,source,oldkey,root,
                        row.get("ci_policy_sha256"),row.get("ci_evidence_sha256"),row.get("native_p256_key_sha256"),phase)
    _check(set(row)==set(bound)|{"target_stores","target_backup_key_sha256"} and all(row[k]==v for k,v in bound.items()))
    staged=_projection(row["target_stores"])
    _check(staged["website"]==bound["source_stores"]["website"])
    schemas={n:r["schema_sha256"] for n,r in staged.items()}
    for n in ("staff","reg"):_check(schemas[n]!=bound["source_stores"][n]["schema_sha256"])
    images={n:_snapshot(gen,n,owner,schemas[n]) for n,owner in STORES.items()}
    actual=store_state(images,schemas)
    if phase=="pending":
        _check(actual==staged)
        for n,added,applied in (("staff",STAFF_TABLES,[19]),("reg",REG_TABLES,[14])):
            with _connect(source/n/(n+".sqlite3")) as before,_connect(gen/n/(n+".sqlite3")) as after:
                old_rows,new_rows=_rows(before),_rows(after)
                _check(set(new_rows)-set(old_rows)==added and all(new_rows[k]==v for k,v in old_rows.items())
                       and all(new_rows[k][1]==0 for k in added))
                old_ddl,new_ddl=_schema_rows(before),_schema_rows(after)
                _check(all(r in new_ddl for r in old_ddl) and {(r[0],r[1],r[2]) for r in new_ddl if r not in old_ddl}=={("table",t,t) for t in added})
                history,added_history=_history(before),_history(after)
                _check(added_history[:len(history)]==history and [r[0] for r in added_history[len(history):]]==applied)
    fresh=private_read(gen,"backup-key.bin",32);_check(len(fresh)==32 and fresh!=oldkey and _digest(fresh)==row["target_backup_key_sha256"])
    _,tag,_=_keys(oldkey,anchor);_check(_plan(gen,tag)==_plan(source,tag))
    _check(private_read(gen,"runtime-marker.json",2048)==encode_canonical(_marker(row))
           and private_read(gen,"test-config.json",1024)==CONFIG)
    backups=_root(gen/"backups")
    if phase=="pending":_check(not any(backups.iterdir()))
    continuity=_digest(encode_canonical({n:[r["schema_sha256"],r["store_sha256"]] for n,r in actual.items()}))
    if phase=="committed" and pending is not None:_check(pending["continuity"]==continuity)
    # Source chain and frozen continuity independently rechecked; only active
    # committed v3 rows may evolve. Neither proof mutates a journal or store.
    if phase=="pending":again=verify_v2(root,cache,key,host,old,anchor,clock=clock)
    else:again=verify_retained_for_recovery(root,cache,key,host,old,anchor,release,expected_evidence,clock=clock)
    _check(again==proof and private_read(source,"backup-key.bin",32)==oldkey
           and private_read(gen,"backup-key.bin",32)==fresh and private_read(gen,"generation-evidence.json",8192)==raw
           and all(_snapshot(gen,n,owner,schemas[n])==images[n] for n,owner in STORES.items())
           and journal._existing(journal._name(manifest))==(release,manifest)
           and journal.state()==state and private_read(root,"state.json",8192)==saved)
    require_no_local_bootstrap(root)
    if linked is not None:
        _check(resolve(root,journal,current,anchor,expected_evidence,binding,pending=False)==linked)
    return {"generation":gen,"anchor_release":release,"source_generation":source,"source_anchor_evidence":anchor,
            "source_anchor_manifest":proof["target_manifest_sha256"],"source_release":old,
            "source_continuity":proof["selected_continuity"],"selected_continuity":continuity,
            "selected_manifest_sha256":selected_digest or digest,"evidence_sha256":expected_evidence,"committed":phase=="committed",
            "pending":pending is not None,"target_stores":staged}

def verify_successor_pending(root,cache,key,host,target,anchor,expected_evidence,*,clock=time):
    """Exact pending same-generation owner-only successor; current remains v3."""
    from .recovery_owner_successor_links import resolve
    root,cache,target=map(_root,(root,cache,target))
    journal=_ExistingJournal(root,key,host,clock);state=journal.state()
    _check(state["pending"] is not None and state["current"] is not None and not state["blocked"])
    current,_=journal._existing(state["current"])
    proof=verify_committed(root,cache,key,host,current,anchor,expected_evidence,clock=clock)
    binding=_digest(private_read(root,"host-binding.json",4096))
    link=resolve(root,journal,target,anchor,expected_evidence,binding,pending=True)
    _check(link.get("predecessor",link["anchor"])==current and link["anchor"]==proof["anchor_release"] and link["generation"]==proof["generation"]
           and link["source_continuity"]==proof["selected_continuity"] and journal.state()==state)
    digest,_=connected_arguments(target)
    return {**proof,"committed":False,"pending":True,"same_generation":True,"selected_manifest_sha256":digest,
            "pending_source_continuity":link["source_continuity"]}
