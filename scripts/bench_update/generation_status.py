"""Read-only local committed TEST generation projection; no runtime claims."""
from hashlib import sha256
from time import time

from lfc_foundation.ecosystem.bench import SERVICES
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.ecosystem.status import snapshot
from lfc_foundation.values import decode_canonical,encode_canonical
from .connected_runtime import connected_arguments
from .generation_validation import _retained_source,verify_committed_generation
from .local_bootstrap import require_no_local_bootstrap
from .migration_preview import _snapshot
from .operator_status import _binding,_ExistingJournal,_locked,_root
from .persistent_runtime import CONFIG,private_read


def generation_status(root,cache,key,host,evidence_sha256=None,*,recovery_evidence_sha256=None,clock=time,include_store_inventory=False):
    """Inspect only an exact committed generation under the existing locks.

    Report data/store verification, not live health, readiness or authority.
    A pending/interrupted journal is reported without attempting recovery.
    """
    if type(include_store_inventory) is not bool:raise ReleaseError("Invalid store inventory selector")
    root,cache=_root(root),_root(cache)
    with _locked(root/"connected-session.lock"),_locked(root/"update.lock"):
        require_no_local_bootstrap(root)
        _binding(root,cache,key,host)
        journal=_ExistingJournal(root,key,host,clock)
        state_raw=private_read(root,"state.json",8192);state=journal.state()
        # Use the same signed journal consistency checks as operator status.
        # A valid current manifest does not prove that its highwater, result,
        # or pending successor agree with the owning journal.
        snapshot(journal)
        if state["current"] is None or state["blocked"]:
            raise ReleaseError("No verified committed TEST generation")
        release,manifest=journal._existing(state["current"])
        digest,args=connected_arguments(release)
        binding_raw=private_read(root,"host-binding.json",4096)
        binding=decode_canonical(binding_raw)
        initial,initial_manifest=_retained_source(journal,binding["bootstrap_manifest_sha256"])
        _,initial_args=connected_arguments(initial)
        from .credential_generation_runtime import is_credential_release
        from .credential_generation_validation import _source_kind,verify_committed
        credential_source=False
        if initial_args[1] in ("round2-role","round3-reviewed-pairing"):
            try:_source_kind(initial,initial_manifest);credential_source=True
            except (ValueError,ReleaseError):pass
        recovery=False
        if recovery_evidence_sha256 is not None:
            from .generation_validation import _sha
            from .recovery_generation_runtime import _exact
            from .recovery_generation_stage import V3_TARGET,V3_COMMITS
            from .recovery_migration_preview import SOURCE
            if not credential_source or not _sha(evidence_sha256) or not _sha(recovery_evidence_sha256):
                raise ReleaseError("Independent v2 and v3 evidence required")
            from .recovery_owner_successor_links import exact as exact_owner_successor
            recovery=_exact(manifest,V3_TARGET,V3_COMMITS) or exact_owner_successor(manifest)
            if not recovery and not _exact(manifest,SOURCE):raise ReleaseError("Unreviewed recovery profile current")
        if recovery:
            from .recovery_generation_validation import verify_committed as verify_recovery
            proof=verify_recovery(root,cache,key,host,release,evidence_sha256,recovery_evidence_sha256,clock=clock)
            anchor=connected_arguments(proof["anchor_release"])[0];fingerprint=proof["selected_continuity"];migration=True
        elif credential_source and is_credential_release(manifest):
            if evidence_sha256 is None:raise ReleaseError("Reviewed credential generation digest required")
            proof=verify_committed(root,cache,key,host,release,evidence_sha256,clock=clock)
            anchor=proof["target_manifest_sha256"];fingerprint=proof["selected_continuity"];migration=True
        elif initial_args[1]=="round2-department" and args[1]=="round2-role":
            if evidence_sha256 is None:
                raise ReleaseError("Reviewed generation digest required")
            proof=verify_committed_generation(root,cache,key,host,release,evidence_sha256,clock=clock)
            anchor=proof["target_manifest_sha256"]
            fingerprint=proof["selected_continuity"]
            migration=True
        else:
            # An original-runtime projection is not a reviewed migration.
            # Never silently discard a supplied independent generation digest.
            if evidence_sha256 is not None:
                raise ReleaseError("Review evidence does not identify a selected TEST generation")
            original=_root(binding["runtime_root"])
            marker_raw=private_read(original,"runtime-marker.json",2048)
            marker=decode_canonical(marker_raw)
            config=private_read(original,"test-config.json",1024)
            backup_key=private_read(original,"backup-key.bin",32)
            if config!=CONFIG or len(backup_key)!=32:
                raise ReleaseError("Original TEST store custody mismatch")
            rows={}
            for _,(owner,_,store) in SERVICES.items():
                if store:
                    schema=marker["schemas"][store]
                    data=_snapshot(original,store,owner,schema)
                    rows[store]=[schema,sha256(data).hexdigest()]
            fingerprint=sha256(encode_canonical(rows)).hexdigest()
            anchor=binding["bootstrap_manifest_sha256"]
            migration=False
            if (private_read(original,"runtime-marker.json",2048)!=marker_raw
                    or private_read(original,"test-config.json",1024)!=config
                    or private_read(original,"backup-key.bin",32)!=backup_key):
                raise ReleaseError("Original TEST store identity changed")
        store_inventory=None
        if include_store_inventory:
            from .generation_store_inventory import inventory
            store_inventory=inventory(proof["generation"] if migration else original,fingerprint)
        if (private_read(root,"state.json",8192)!=state_raw
                or private_read(root,"host-binding.json",4096)!=binding_raw
                or journal._existing(state["current"])!=(release,manifest)):
            raise ReleaseError("Journal changed during generation inspection")
        result={"schema_version":1,"profile":"test","observed_at":int(clock()),
                "status":"verified-committed-generation","selected_migrated_generation":migration,
                "current_release_id":manifest["release_id"],"current_sequence":manifest["sequence"],
                "current_manifest_sha256":digest,"generation_anchor_manifest_sha256":anchor,
                "selected_store_continuity_sha256":fingerprint,"pending_recovery":state["pending"] is not None,
                "live_health_checked":False,"activation_authorized":False,"read_only":True}
        if store_inventory is not None:
            result["store_inventory_schema_version"]=1;result["stores"]=store_inventory
        if recovery_evidence_sha256 is not None:
            result["selected_recovery_generation"]=recovery
            if recovery:result["credential_anchor_manifest_sha256"]=proof["source_anchor_manifest"]
        return result
