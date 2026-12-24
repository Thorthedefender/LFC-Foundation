"""Actual Chromium desktop/mobile selected TEST operator status layout."""
from pathlib import Path
from threading import Thread
import sys
from playwright.sync_api import sync_playwright,expect
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from native_bench.selected_account_tiles import SelectedTiles


class Gateway:
    origin="https://192.168.1.143:34567";fingerprint="a"*64
    def active(self):return True
    def remaining(self):return 420


def run(chrome):
    website={"mode":"private","network_scope":"private-peer-allowlist","origin":"https://192.168.1.143:34568","fingerprint":"b"*64}
    with sync_playwright() as playwright:
        browser=playwright.chromium.launch(executable_path=str(chrome),headless=True)
        try:
            for size in ((390,844),(1280,800)):
                with SelectedTiles(Gateway(),Path("/tmp/synthetic-trust"),website) as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    ctx=browser.new_context(viewport={"width":size[0],"height":size[1]})
                    page=ctx.new_page()
                    try:
                        page.goto(server.origin);page.get_by_label("One-time code").fill(server.access.code)
                        page.get_by_role("button",name="Open test console").click()
                        expect(page.get_by_role("heading",name="Selected persistent TEST session")).to_be_visible()
                        expect(page.get_by_role("heading",name="Native account connection")).to_be_visible()
                        expect(page.get_by_role("heading",name="Attendee Website")).to_be_visible()
                        expect(page.get_by_text("Approved private peers only",exact=True)).to_be_visible()
                        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                        expect(page.get_by_role("button",name="Stop this TEST session")).to_be_visible()
                        expect(page.get_by_role("button",name="Role change")).to_have_count(0)
                        page.get_by_role("button",name="Stop this TEST session").click()
                        expect(page.get_by_text("Selected TEST connection is stopping. Persistent accounts remain.")).to_be_visible()
                        assert not server.active()
                    finally:
                        ctx.close();server.shutdown();thread.join(3)
        finally:browser.close()
    print("PASS actual Chromium 390x844/1280x800 selected account tiles sign-in/status/stop, no horizontal overflow.")

if __name__=="__main__":run(Path(sys.argv[1]).resolve())
