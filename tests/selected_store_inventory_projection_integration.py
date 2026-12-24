"""Actual signed recovered-v3 and linked Owner37 minimized TEST store projection."""
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch
import json,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from selected_credentials_integration import run
from recovery_watcher_integration import witness
from recovery_profile_export_integration import export
from recovery_owner_successor_activation_integration import after
from selected_browser_recovery_integration import after as browser_recovery
from generation_activation_integration import manifest_at,state_at
from bench_update.recovery_generation_validation import verify_committed
from bench_update.store_inventory_projection import read_snapshot
from bench_update.operator_status import _locked
from stable_test_signing_supervisor_integration import HOST


def inspect(s,active,eid,retained):
    options=(s.host,s.cache.root,s.cache.key,HOST)
    proof=verify_committed(*options,active,s.evidence,eid)
    tracked=[s.host/"state.json",s.host/"host-binding.json",s.root/"profile-recovery.json"]
    tracked += [g/n/(n+".sqlite3") for g in (proof["generation"],proof["source_generation"]) for n in ("staff","reg","website")]
    before={p:sha256(p.read_bytes()).hexdigest() for p in tracked}
    result=read_snapshot(*options,s.evidence,recovery=eid)
    assert result["status"]=="available" and result["generation"]=="recovery"
    assert result["retained_anchor"]==retained and result["current_sequence"]==state_at(s.host)["highwater"]
    assert result["stores"]["staff"]["latest_migration"]==19 and result["stores"]["reg"]["latest_migration"]==14
    assert all(row["integrity"]=="verified" and row["snapshot_bytes"]>=100 for row in result["stores"].values())
    assert not result["operations_enabled"] and not result["live_health_checked"] and result["read_only"]
    for forbidden in (str(s.root),s.evidence,eid,manifest_at(active),manifest_at(proof["anchor_release"]),proof["selected_continuity"]):
        assert forbidden not in json.dumps(result)
    with _locked(s.host/"connected-session.lock"):
        busy=read_snapshot(*options,s.evidence,recovery=eid)
        assert busy["status"]=="busy" and not busy["stores"] and busy["current_sequence"] is None
    wrong=read_snapshot(*options,s.evidence,recovery="0"*64)
    assert wrong["status"]=="unavailable" and not wrong["stores"]
    assert before=={p:sha256(p.read_bytes()).hexdigest() for p in tracked}
    print("PASS: selected actual TEST redacted per-store metadata projection", "retained anchor" if retained else "original anchor", "and busy/wrong-evidence denial",flush=True)


if __name__=="__main__":
    old,anchor,current,target,successor=map(lambda p:Path(p).resolve(),sys.argv[1:])
    def selected(s,epoch,active,eid):
        inspect(s,active,eid,False)
        def final(s,epoch,active,eid):
            browser_recovery(s,epoch,active,eid)
            inspect(s,active,eid,True)
        import selected_browser_recovery_integration as browser
        with patch.object(browser,"after",side_effect=final):
            after(s,epoch,active,eid,successor)
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
        post_reopen=lambda s,epoch:witness(s,epoch,target,via_cache=True,via_profile_delivery=True,before_activate=export,after=selected))
