"""Actual signed recovered v3 and Owner37 successor store identity dashboard."""
from hashlib import sha256
from pathlib import Path
from threading import Thread
from unittest.mock import patch
import sys,subprocess

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from playwright.sync_api import sync_playwright,expect
from selected_credentials_integration import run
from recovery_watcher_integration import witness
from recovery_profile_export_integration import export
from recovery_owner_successor_activation_integration import after
from selected_browser_recovery_integration import after as browser_recovery
from generation_activation_integration import state_at,manifest_at
from bench_update.recovery_generation_validation import verify_committed
from stable_test_signing_supervisor_integration import HOST
from bench_profile import load_profile
from profile_dashboard import ProfileController,Dashboard


def digest(path):return sha256(path.read_bytes()).hexdigest()


def inspect_dashboard(s,active,eid,chrome,retained):
    profile=s.root/"profile-recovery.json"
    proof=verify_committed(s.host,s.cache.root,s.cache.key,HOST,active,s.evidence,eid)
    current=manifest_at(active);anchor=manifest_at(proof["anchor_release"])
    assert (current!=anchor)==retained
    sequence=state_at(s.host)["highwater"]
    watched=[s.host/"state.json",s.host/"host-binding.json",profile]
    watched += [g/n/(n+".sqlite3") for g in (proof["generation"],proof["source_generation"]) for n in ("staff","reg","website")]
    before={p:digest(p) for p in watched}
    with Dashboard(ProfileController(profile,load_profile(profile))) as server,sync_playwright() as pw:
        thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            browser=pw.chromium.launch(executable_path=str(chrome),args=["--no-sandbox"])
            for width,height in ((1280,900),(390,844)):
                # Each dashboard admits one local session. Reuse the same
                # browser context before switching from desktop to mobile.
                if width==1280:
                    ctx=browser.new_context(viewport={"width":width,"height":height})
                    page=ctx.new_page()
                    assert page.goto(server.origin+"/stores").status==403
                    page.goto(server.origin)
                    page.get_by_label("One-time code").fill(server.access.code)
                    page.get_by_role("button",name="Open test console").click()
                    page.get_by_role("link",name="Verify store status").click()
                else:
                    page.set_viewport_size({"width":width,"height":height})
                    page.reload()
                expect(page.get_by_text(f"Current release sequence {sequence}",exact=True)).to_be_visible(timeout=30000)
                expect(page.get_by_text("Reviewed recovery generation",exact=False)).to_be_visible()
                expect(page.get_by_text("Verified owning databases",exact=True)).to_be_visible()
                for owner in ("LFC-Staff-System","LFC-Reg-System","LFC-Website"):
                    expect(page.get_by_text(owner,exact=True)).to_be_visible()
                assert page.get_by_text("Integrity and schema verified",exact=False).count()==3
                expect(page.get_by_text("Latest migration 19",exact=False)).to_be_visible()
                expect(page.get_by_text("Latest migration 14",exact=False)).to_be_visible()
                label="Existing verified database generation retained" if retained else "Current release is the database generation anchor"
                expect(page.get_by_text(label,exact=False)).to_be_visible()
                expect(page.get_by_text("no live health, database change, or migration",exact=False)).to_be_visible()
                page.get_by_text("Exact reviewed manifest identities",exact=True).click()
                expect(page.get_by_text("Current software release SHA-256",exact=True)).to_be_visible()
                expect(page.get_by_text("Database generation anchor SHA-256",exact=True)).to_be_visible()
                assert page.locator("details code").all_text_contents()==[current,anchor]
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                for hidden in (str(s.root),s.evidence,eid):assert hidden not in page.content()
            page.get_by_role("button",name="Sign out").click()
            expect(page.get_by_label("One-time code")).to_be_visible()
            ctx.close();browser.close()
        finally:server.shutdown();thread.join(5)
    assert before=={p:digest(p) for p in watched}
    print("PASS: actual local authenticated Chromium desktop/mobile store identity", "retained anchor" if retained else "original recovery anchor", "and read-only data unchanged",flush=True)


if __name__=="__main__":
    old,anchor,current,target,successor,chrome=map(lambda p:Path(p).resolve(),sys.argv[1:])
    print(subprocess.check_output([str(chrome),"--version"],text=True,timeout=15).strip(),flush=True)
    def selected(s,epoch,active,eid):
        inspect_dashboard(s,active,eid,chrome,False)
        def final(s,epoch,active,eid):
            browser_recovery(s,epoch,active,eid)
            inspect_dashboard(s,active,eid,chrome,True)
        import selected_browser_recovery_integration as browser
        with patch.object(browser,"after",side_effect=final):
            after(s,epoch,active,eid,successor)
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
        post_reopen=lambda s,epoch:witness(s,epoch,target,via_cache=True,via_profile_delivery=True,before_activate=export,after=selected))
