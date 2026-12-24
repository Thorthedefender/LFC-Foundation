"""Actual selected signed TEST host, local authenticated desktop/mobile empty-lab controls."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
import sys,json,subprocess

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from playwright.sync_api import sync_playwright,expect
from selected_credentials_integration import run
from recovery_watcher_integration import witness
from recovery_profile_export_integration import export
from recovery_owner_successor_activation_integration import after
from selected_browser_recovery_integration import after as browser_recovery
from bench_update.recovery_generation_validation import verify_committed
from stable_test_signing_supervisor_integration import HOST
from bench_profile import load_profile
from profile_dashboard import ProfileController,Dashboard


def digest(p):return sha256(p.read_bytes()).hexdigest()


def gui(s,active,eid,chrome):
    profile=s.root/"profile-recovery.json";marker=s.host/"host-binding.json"
    proof=verify_committed(s.host,s.cache.root,s.cache.key,HOST,active,s.evidence,eid)
    watched=[profile,marker,s.host/"state.json"]+[g/n/(n+".sqlite3") for g in (proof["generation"],proof["source_generation"]) for n in ("staff","reg","website")]
    before={p:digest(p) for p in watched}
    with TemporaryDirectory(prefix="lfc-lab-gui-") as td,sync_playwright() as pw:
        parent=Path(td);workspace=parent/"labs";workspace.mkdir(mode=0o700)
        key=parent/"synthetic.key";key.write_bytes(bytes(range(32)));key.chmod(0o600)
        from generation_activation_integration import manifest_at
        plan=parent/"lab-plan.json"
        args=[sys.executable,"-E",str(ROOT/"scripts/operator/benchctl.py"),"--profile",str(profile),"database-lab-dashboard-plan-export",
              "--expected-profile-sha256",digest(profile),"--expected-host-binding-sha256",digest(marker),"--expected-current-manifest-sha256",manifest_at(active),
              "--workspace",str(workspace),"--output-plan",str(plan),"--backup-key",str(key),"--expected-backup-key-sha256",digest(key),"--confirm-local-test-lab-plan"]
        wrong=args.copy();wrong[wrong.index("--expected-backup-key-sha256")+1]="0"*64
        assert subprocess.run(wrong,capture_output=True,timeout=45).returncode==2 and not plan.exists()
        wrong=args.copy();wrong[wrong.index("--output-plan")+1]=str(workspace/"never-plan.json")
        assert subprocess.run(wrong,capture_output=True,timeout=45).returncode==2 and not (workspace/"never-plan.json").exists()
        exported=json.loads(subprocess.run(args,capture_output=True,check=True,timeout=45).stdout)
        assert exported["plan_sha256"]==digest(plan) and exported["backup_restore_configured"] and not exported["activation_authorized"]
        assert subprocess.run(args,capture_output=True,timeout=45).returncode==2
        controller=ProfileController(profile,load_profile(profile),lab_plan_path=plan,lab_plan_sha=exported["plan_sha256"])
        try:ProfileController(profile,load_profile(profile),lab_plan_path=plan,lab_plan_sha="0"*64);raise AssertionError("wrong plan accepted")
        except ValueError:pass
        except RuntimeError:pass
        with Dashboard(controller) as server:
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                browser=pw.chromium.launch(executable_path=str(chrome),args=["--no-sandbox"])
                context=browser.new_context(viewport={"width":1280,"height":900});page=context.new_page();page.set_default_timeout(120000)
                page.goto(server.origin);expect(page.get_by_label("One-time code")).to_be_visible()
                assert "Review new empty databases" not in page.content()
                page.get_by_label("One-time code").fill(server.access.code);page.get_by_role("button",name="Open test console").click()
                expect(page.get_by_role("heading",name="Independent TEST database lab")).to_be_visible()
                page.get_by_role("button",name="Review new empty databases").click();expect(page.get_by_role("button",name="Create new empty TEST lab")).to_be_visible()
                page.get_by_role("button",name="Cancel review").click();assert not list(workspace.iterdir())
                page.get_by_role("button",name="Review new empty databases").click();page.get_by_role("button",name="Create new empty TEST lab").click(timeout=300000)
                expect(page.get_by_text("New independent empty TEST lab verified",exact=False)).to_be_visible()
                expect(page.get_by_text("Latest verified lab:",exact=False)).to_be_visible()
                for owner in ("LFC-Staff-System","LFC-Reg-System","LFC-Website"):expect(page.get_by_text(owner,exact=False).last).to_be_visible()
                page.set_viewport_size({"width":390,"height":844});page.reload();assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                page.get_by_role("button",name="Recheck read-only lab").click();expect(page.get_by_text("Read-only independent TEST lab verified",exact=False)).to_be_visible()
                page.get_by_role("button",name="Review encrypted backup and isolated restore").click()
                expect(page.get_by_text("Source receipt SHA-256",exact=False)).to_be_visible()
                page.get_by_role("button",name="Verify encrypted backup and isolated restore").click(timeout=300000)
                expect(page.get_by_text("Encrypted backup and isolated restore verified",exact=False)).to_be_visible()
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                for hidden in (str(s.root),str(workspace),str(key),s.evidence,eid):assert hidden not in page.content()
                assert len(list(workspace.glob("lab-*/creation-receipt.json")))==1 and len(list(workspace.glob("proof-*/recovery-receipt.json")))==1
                plan_before=plan.read_bytes();plan.write_bytes(plan_before+b" ")
                page.reload();assert "Latest verified lab:" not in page.content()
                page.get_by_role("button",name="Review new empty databases").click();assert "Create new empty TEST lab" not in page.content()
                plan.write_bytes(plan_before)
                page.get_by_role("button",name="Sign out").click();expect(page.get_by_label("One-time code")).to_be_visible()
                context.close();browser.close()
            finally:server.shutdown();thread.join(5)
    assert before=={p:digest(p) for p in watched}
    print("PASS: actual exact local lab plan export, plan revocation, authenticated desktop/mobile review/create/inspect/encrypted restore and source bytes unchanged",flush=True)


if __name__=="__main__":
    old,anchor,current,target,successor,chrome=map(lambda p:Path(p).resolve(),sys.argv[1:])
    def selected(s,epoch,active,eid):
        def final(s,epoch,active,eid):
            browser_recovery(s,epoch,active,eid);gui(s,active,eid,chrome)
        import selected_browser_recovery_integration as browser
        with patch.object(browser,"after",side_effect=final):after(s,epoch,active,eid,successor)
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
        post_reopen=lambda s,epoch:witness(s,epoch,target,via_cache=True,via_profile_delivery=True,before_activate=export,after=selected))
