"""Exact v3 sealed context, distinct old context and retained synthetic keys."""
from hashlib import sha256
from hmac import digest
from pathlib import Path
import os,sys,subprocess
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from selected_credentials_integration import run,paths,denied
from recovery_watcher_integration import witness
from native_bench.selected_recovery_credentials import sealed_recovery_credentials,open_recovery_credentials
from native_bench.selected_credentials import sealed_selected_credentials,open_selected_credentials
from bench_update.supervisor import BenchSupervisor
from bench_update.persistent_runtime import private_read
from bench_update.recovery_generation_validation import verify_committed
from stable_test_signing_supervisor_integration import HOST
from lfc_foundation.ecosystem.engine import TestHostRuntime

def child(fd,release,epoch):
    pp=paths(release)
    stores=open_recovery_credentials(fd,release,pp)
    assert stores.recovery_generation and stores.staff.parent==stores.reg.parent
    sys.path[:0]=[str(p) for p in pp.values()]
    from native_bench.selected_training import read_training_scope
    assert read_training_scope(stores,clock=lambda:epoch)["org"]
    print("PASS: actual inherited v3 sealed child reads authenticated migrated plan",flush=True)

def after(s,epoch,selected,eid):
    binding=sha256(private_read(s.host,"host-binding.json",4096)).hexdigest()
    proof=verify_committed(s.host,s.cache.root,s.cache.key,HOST,selected,s.evidence,eid)
    original=private_read(s.generation,"backup-key.bin",32);fresh=private_read(proof["generation"],"backup-key.bin",32)
    assert original!=fresh
    p=paths(selected)
    supervisor=BenchSupervisor(s.cache,b"",None,s.host,TestHostRuntime(),None,None)
    with supervisor.session_release(inherit_lock=True) as (release,lease):
        assert release==selected
        base=(s.host,s.cache.root,s.cache.key,HOST,binding,release,s.evidence,eid,lease)
        def rejected(*args):
            with sealed_recovery_credentials(*args):raise AssertionError("unexpected context")
        denied(lambda:rejected(*base[:6],"0"*64,*base[7:]))
        denied(lambda:rejected(*base[:7],"0"*64,lease))
        denied(lambda:rejected(*base[:-1],-1))
        def old():
            with sealed_selected_credentials(*base[:7],lease):raise AssertionError("v2 accepted v3")
        denied(old)
        with sealed_recovery_credentials(*base) as fd:
            denied(lambda:open_selected_credentials(os.dup(fd),release,p))
            bad={**p,"staff":paths(proof["source_release"])["staff"]}
            denied(lambda:open_recovery_credentials(os.dup(fd),release,bad))
            stores=open_recovery_credentials(os.dup(fd),release,p)
            assert stores.recovery_generation and stores.staff==proof["generation"]/"staff"
            prk=digest(bytes.fromhex(s.evidence),original,"sha256")
            for actual,info in ((stores.staff_wrap_key,b"LFC TEST selected staff TOTP wrapping v1"),(stores.fixture_tag_key,b"LFC TEST selected training plan integrity v1"),(stores.badge_signing_key,b"LFC TEST selected training badge signing v1")):
                assert actual.reveal_bytes()==digest(prk,info+b"\x01","sha256")
                assert actual.reveal_bytes()!=digest(digest(bytes.fromhex(eid),fresh,"sha256"),info+b"\x01","sha256")
            subprocess.run([sys.executable,str(Path(__file__).resolve()),"child",str(fd),str(release),str(epoch+300)],pass_fds=(fd,lease),check=True,timeout=90)
    print("PASS: v3 separate purpose, exact provider/lease/anchor/evidence, original key derivation and new backup separation",flush=True)

if __name__=="__main__":
    if sys.argv[1]=="child":child(int(sys.argv[2]),Path(sys.argv[3]),int(sys.argv[4]))
    else:
        old,anchor,current,target=map(lambda x:Path(x).resolve(),sys.argv[1:])
        run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,post_reopen=lambda s,epoch:witness(s,epoch,target,after=after))
