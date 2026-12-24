"""Actual signed current37 selected data copied to reviewed recovery schema19/14.

Existing selected runtime and physical kit remain immutable. The new
provider artifacts are exact development inputs, not a signed target.
"""
from pathlib import Path
from hashlib import sha256
import json,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from selected_credentials_integration import run,denied,HANDLE,NEW,SEED
from generation_activation_integration import manifest_at
from bench_update.operator_status import _ExistingJournal,_locked
from bench_update.recovery_migration_preview import _reviewed_copies,preview,TARGET
from stable_test_signing_supervisor_integration import HOST


def witness(s,epoch,target):
    from lfc_foundation.data import LocalStore,StoreConfig
    from lfc_foundation.security import SecretValue
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from bench_update.persistent_runtime import private_read
    from native_bench.selected_training import PLAN
    from lfc_foundation.values import decode_canonical
    journal=_ExistingJournal(s.host,s.cache.key,HOST,lambda:epoch)
    current,_=journal._existing(journal.state()["current"]);expected=manifest_at(current)
    original=private_read(s.host,"state.json",8192)
    gen_files=[s.generation/n/(n+".sqlite3") for n in ("staff","reg","website")]
    hashes=[sha256(p.read_bytes()).hexdigest() for p in gen_files]
    # Wrong independent trust, lease conflict and wrong source must not migrate.
    denied(lambda:preview(s.host,s.cache.root,s.cache.key,HOST,target,expected,"0"*64))
    denied(lambda:preview(s.host,s.cache.root,s.cache.key,HOST,target,"0"*64,s.evidence))
    with _locked(s.host/"connected-session.lock"):
        denied(lambda:preview(s.host,s.cache.root,s.cache.key,HOST,target,expected,s.evidence))
    # The public entry point has no staged generation or activation authority.
    report=preview(s.host,s.cache.root,s.cache.key,HOST,target,expected,s.evidence)
    assert report["status"]=="reviewed-copy-only" and not report["staged"] and not report["activation_authorized"]
    assert [report["stores"][k]["migrations"] for k in ("staff","reg","website")]==[[19],[14],[]]
    assert all(r["original_rows_preserved"] and r["added_tables_empty"] for r in report["stores"].values())
    assert private_read(s.host,"state.json",8192)==original
    # A separate isolated witness exercises the exact new provider copies and
    # original anchor key/salt. No selected data or journal mutation.
    with _reviewed_copies(s.host,s.cache.root,s.cache.key,HOST,target,expected,s.evidence) as copy:
        sys.path[:0]=[str(copy.artifacts/TARGET[k][0]) for k in ("staff-service","registration-service","website-service","owner-service")]
        from staff_system.identity.local_credentials import LocalStaffCredentials
        from staff_system.identity.local_mfa import otp
        from staff_system.identity.local_recovery import LocalStaffRecovery
        from reg_system.identity.local_credentials import LocalAttendeeCredentials
        from reg_system.identity.local_recovery import LocalAttendeeRecovery
        from reg_system.identity import AttendeeAuthority
        from reg_system.portal.domain import Portal
        from reg_system.domain import EventScope
        from reg_system.badges.credential import BadgeCredential
        from reg_system.badges import Badges
        plan=decode_canonical(private_read(copy.root,PLAN,8192))["plan"]
        witness=json.loads((s.root.parent/"native-only-test-ids.json").read_bytes())
        assert (plan["org"],plan["event"])==(witness["org"],witness["event"])
        now=[epoch+600];clock=lambda:now[0]
        code=lambda:SecretValue(otp(SEED,now[0]//30).encode())
        new_secret=SecretValue(b"Synthetic selected credential recovered 101!")
        with LocalStore(StoreConfig(copy.root/"staff","LFC-Staff-System","test")) as store:
            core=LocalStaffCredentials(store,copy.wrap,clock=clock);native="android-staff"
            session=core.login(HANDLE,SecretValue(NEW.encode()),code(),native)
            assert core.account(session.token,native)["actor_id"]==witness["staff"]
            assert store.connection.execute("SELECT m.role FROM staff_memberships m JOIN staff_local_credentials c ON c.invite_id=m.id WHERE c.actor_id=?",(witness["staff"],)).fetchone()==("volunteer",)
            # The retained encrypted TOTP seed is usable; issue and reset on
            # the new copy, never on the selected source.
            now[0]+=30;recovery=LocalStaffRecovery(store,copy.wrap,clock=clock)
            saved=recovery.issue(session.token,native,SecretValue(NEW.encode()),code())
            now[0]+=30;recovery.recover(HANDLE,native,saved.code,new_secret,code())
            assert core.inspect(session.token,native)=={"active":False}
            now[0]+=30;fresh=core.login(HANDLE,new_secret,code(),native)
            assert core.account(fresh.token,native)["actor_id"]==witness["staff"]
        with LocalStore(StoreConfig(copy.root/"reg","LFC-Reg-System","test")) as store:
            core=LocalAttendeeCredentials(store,clock=clock);client="android-attendee"
            password=SecretValue(b"Synthetic native rotated credential 94!")
            access=core.login(HANDLE,password,client)
            assert core.account(access.token,client)["actor_id"]==witness["attendee"]
            auth=AttendeeAuthority(store,core.trust(client),core.introspector(client),clock=clock)
            session=auth.open_session(access.token,client);scope=EventScope(plan["org"],plan["event"])
            portal=Portal(auth,clock=clock)
            assert portal.profile_view(session.secret,access.token,client,scope,witness["profile"])["attendee_id"]==witness["profile"]
            assert portal.order_view(session.secret,access.token,client,scope,witness["order"])["receipt_available"] is True
            public=Ed25519PrivateKey.from_private_bytes(copy.badge.reveal_bytes()).public_key().public_bytes_raw()
            assert public.hex()==witness["badge"]
            badge=BadgeCredential(copy.badge,public,profile="test")
            badge_id=store.connection.execute("SELECT id FROM badges WHERE order_id=? AND hold_id=? AND slot=1",(witness["order"],witness["hold"])).fetchone()[0]
            actual=Badges(store,auth,None,None,badge,clock=clock)._existing(store.connection,badge_id,scope)
            assert badge.verify(actual["credential"])["badge_id"]==badge_id
            # Actual original order, receipt, and same deterministic signed
            # badge survive new recovery operations on the copied schema.
            recovery=LocalAttendeeRecovery(store,clock=clock)
            saved=recovery.issue(access.token,client,password)
            recovery.recover(HANDLE,client,saved.code,new_secret)
            fresh=core.login(HANDLE,new_secret,client)
            assert core.account(fresh.token,client)["actor_id"]==witness["attendee"]
            auth=AttendeeAuthority(store,core.trust(client),core.introspector(client),clock=clock)
            session=auth.open_session(fresh.token,client)
            assert Portal(auth,clock=clock).order_view(session.secret,fresh.token,client,scope,witness["order"])["receipt_available"] is True
    assert private_read(s.host,"state.json",8192)==original
    assert [sha256(p.read_bytes()).hexdigest() for p in gen_files]==hashes
    assert not any(p.name.startswith(".recovery") for p in s.host.iterdir())
    print("PASS: signed selected recovery copy; exact schema19/14, original MFA seed, role, account, receipt, deterministic signed badge, recovery mutations only copied stores; prior journal and bytes unchanged.",flush=True)


if __name__=="__main__":
    old,anchor,current,target=map(lambda x:Path(x).resolve(),sys.argv[1:])
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
        post_reopen=lambda s,epoch:witness(s,epoch,target))
