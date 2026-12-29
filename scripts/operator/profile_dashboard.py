"""Private literal-loopback persistent TEST profile dashboard.

The reviewed profile cannot be edited via HTTP. This is a local onsite
operator surface, not the Master owner API or an account issuer.
"""
from datetime import datetime,timezone
from html import escape
from http.server import HTTPServer
from pathlib import Path
from subprocess import run,TimeoutExpired
from time import monotonic
from math import isfinite
from uuid import uuid4
import re

from bench_profile import load_profile
from recovery_dashboard_plan import load_plan
from benchctl import command,ROOT
from profile_service import service_command
from profile_store_display import store_status_panel
from bench_update.report_projection import read_report_snapshot
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.values import decode_canonical
from pi2_web_console import LocalAccess,TileHandler,ACCESS_SECONDS,html_page,login_page,read_form

_HASH=re.compile(r"[a-f0-9]{64}")
REVIEW_SECONDS=30
RECOVERY_REVIEW_SECONDS=120
RECOVERY_OPERATION_SECONDS=300
DENIED="Action unavailable or denied. Refresh verified status."


class ProfileController:
    """Same typed commands and signed profile used by the terminal."""
    def __init__(self,path,profile,*,recovery_plan_path=None,recovery_plan_sha=None,lab_workspace=None,lab_profile_sha=None,lab_host_sha=None,lab_key_path=None,lab_key_sha=None,lab_plan_path=None,lab_plan_sha=None):
        self.path=Path(path).absolute()
        self.profile=profile
        if (recovery_plan_path is None)!=(recovery_plan_sha is None):
            raise ReleaseError("Independent recovery review plan and digest required together")
        self.recovery_plan_path=recovery_plan_path
        self.recovery_plan_sha=recovery_plan_sha
        if recovery_plan_path is not None:self._recovery_plan()
        self.lab_panel=None
        supplied=(lab_workspace,lab_profile_sha,lab_host_sha)
        if (lab_plan_path is None)!=(lab_plan_sha is None):raise ReleaseError("Exact lab dashboard plan and digest required together")
        if lab_plan_path is not None:
            if any(x is not None for x in (*supplied,lab_key_path,lab_key_sha)):raise ReleaseError("Choose exact plan or direct review, not both")
            from profile_database_lab_plan import load_plan as load_lab_plan
            from profile_database_lab import LabPanel
            plan=load_lab_plan(lab_plan_path,lab_plan_sha,self.path,profile)
            self.lab_panel=LabPanel(self.path,profile,plan.workspace,plan.profile_sha,plan.host_sha,key_path=plan.key_path,key_sha=plan.key_sha,review_plan=(lab_plan_path,lab_plan_sha))
        if any(x is not None for x in (*supplied,lab_key_path,lab_key_sha)):
            if not all(x is not None for x in supplied):raise ReleaseError("Exact independent TEST lab launch review required")
            from profile_database_lab import LabPanel
            self.lab_panel=LabPanel(self.path,profile,*supplied,key_path=lab_key_path,key_sha=lab_key_sha)

    def lab_preview(self):
        self._ready()
        return self.lab_panel.review_create(self.stores()["current_manifest_sha256"])

    def lab_create(self,review):
        self._ready()
        return self.lab_panel.confirm_create(review)

    def lab_inspect(self):
        return self.lab_panel.inspect_latest()

    def lab_recovery_preview(self):
        return self.lab_panel.review_recovery()

    def lab_recovery(self,review):
        return self.lab_panel.confirm_recovery(review)

    def _profile(self):
        current=load_profile(self.path)
        if current!=self.profile:raise ReleaseError("Local reviewed profile changed")
        return current

    def _run(self,mode,extra=(),*,recovery_delivery=None):
        profile=self._profile()
        args=command(profile,mode,recovery_delivery=recovery_delivery)
        if mode=="wake-plan" and extra:
            args=args[:-1]+["request-check",*extra]
        result=run(args,cwd=ROOT,capture_output=True,timeout=RECOVERY_OPERATION_SECONDS if recovery_delivery is not None else 20,check=False)
        if result.returncode!=0 or len(result.stdout)>131072:raise ReleaseError("Typed TEST operation denied")
        return decode_canonical(result.stdout.rstrip(b"\n"))

    def status(self):
        return self._run("status")

    def stores(self):
        return self._run("generation-store-status")

    def watcher_status(self):
        return service_command(self.path,self._profile(),"service-status")

    def watcher_control(self,operation):
        if operation not in ("start","stop"):raise ReleaseError("Unknown TEST watcher operation")
        return service_command(self.path,self._profile(),"service-"+operation)

    def reports(self):
        return read_report_snapshot(self._profile().bench_root/"cache")

    def _ready(self):
        journal=self.status()["journal"]
        if journal["current"] is None or journal["blocked"] or journal["pending"] is not None:
            raise ReleaseError("Existing committed TEST status required")

    def plan(self):
        if self._profile().ci_policy is None:raise ReleaseError("Reviewed CI policy required")
        self._ready()
        plan=self._run("wake-plan")
        if (type(plan) is not dict or set(plan)!={"manifest_sha256","sequence","release_id"}
                or not _HASH.fullmatch(plan["manifest_sha256"]) or type(plan["sequence"]) is not int):
            raise ReleaseError("Invalid release review")
        return plan

    def request(self,expected):
        if self._profile().ci_policy is None or not _HASH.fullmatch(expected):raise ReleaseError("Exact reviewed CI plan required")
        self._ready()
        result=self._run("wake-plan",("--request-id",str(uuid4()),"--expected-manifest-sha256",expected))
        if result.get("status")!="queued" or result.get("manifest_sha256")!=expected:raise ReleaseError("Unable to confirm queued check")
        return result

    def _recovery_plan(self):
        if self.recovery_plan_path is None:raise ReleaseError("No reviewed recovery plan")
        return load_plan(self.recovery_plan_path,self.recovery_plan_sha,self.path,self._profile())

    def recovery_available(self):
        self._recovery_plan()
        self._ready()
        return True

    def recovery_preview(self):
        plan=self._recovery_plan()
        self._ready()
        result=self._run("recovery-cache-preview",recovery_delivery=plan.delivery())
        if type(result) is not dict:raise ReleaseError("Recovery preview response denied")
        continuity=result.get("source_continuity_sha256")
        if (result.get("status")!="reviewed-copy-only" or result.get("profile")!="test"
                or result.get("delivery_verified") is not True
                or result.get("selected_manifest_sha256")!=plan.current_sha
                or result.get("delivery_manifest_sha256")!=plan.target_sha
                or result.get("credential_anchor_evidence_sha256")!=self.profile.migration_sha
                or result.get("staged") is not False or result.get("activation_authorized") is not False
                or type(continuity) is not str or not _HASH.fullmatch(continuity)
                or self._recovery_plan()!=plan):
            raise ReleaseError("Exact recovery preview not confirmed")
        return {"current":plan.current_sha,"target":plan.target_sha,"continuity":continuity}

    def recovery_stage(self,review):
        plan=self._recovery_plan()
        self._ready()
        if (review["current"]!=plan.current_sha or review["target"]!=plan.target_sha
                or not _HASH.fullmatch(review["continuity"])):
            raise ReleaseError("Reviewed recovery target changed")
        result=self._run("recovery-cache-stage",recovery_delivery=plan.delivery(review["continuity"]))
        if type(result) is not dict:raise ReleaseError("Recovery stage response denied")
        evidence=result.get("generation_evidence_sha256")
        if (result.get("status")!="verified-inert-recovery-generation" or result.get("profile")!="test"
                or result.get("target_manifest_sha256")!=plan.target_sha
                or result.get("source_continuity_sha256")!=review["continuity"]
                or result.get("activation_authorized") is not False
                or type(evidence) is not str or not _HASH.fullmatch(evidence)):
            raise ReleaseError("Inert recovery stage not confirmed")
        return evidence


def _text(value):
    return escape(str(value),quote=True)


def _show(controller,action):
    try:return getattr(controller,action)()
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,TimeoutExpired):return None


def _stamp(value):
    try:return datetime.fromtimestamp(value,timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (TypeError,ValueError,OverflowError,OSError):return "Unavailable"


def _view_time(deadline,clock):
    """Advisory duration of the existing browser view; no renewal or admission."""
    now=clock()
    remaining=None
    if type(deadline) in (int,float) and type(now) in (int,float):
        if isfinite(deadline) and isfinite(now):
            remaining=deadline-now
    if remaining is None or remaining>ACCESS_SECONDS:
        label="Browser view time unavailable"
    elif remaining<=0:
        label="Browser view expired"
    elif remaining<1:
        label="Browser view: less than 1s remaining at render time"
    else:
        minutes,seconds=divmod(int(remaining),60)
        label=f"Browser view: {minutes}m {seconds:02d}s remaining at render time"
    return ("<p role='status' class='muted'>"+label+". Refresh the page for a new observation. "
            "Viewing does not renew local access or review authorization. After expiry, open a fresh local console "
            "from the onsite terminal; do not restart the watcher to reconnect.</p>")


def render(controller,csrf,*,message="",section="status",review=None,recovery_review=None,lab_review=None,lab_result=None,
           view_deadline=None,view_clock=monotonic):
    token=f"<input type='hidden' name='csrf' value='{_text(csrf)}'>"
    def button(action,label):return f"<form method='post' action='/action'>{token}<input type='hidden' name='action' value='{action}'><button>{label}</button></form>"
    result=_show(controller,"status")
    journal=result["journal"] if result else None
    current=journal["current"] if journal else None
    status="Verified committed release" if current else "Unavailable / waiting for setup"
    if journal and journal["blocked"]:status="Manual recovery required"
    elif journal and journal["pending"]:status="Activation pending"
    status_html="<p>"+status+"</p>"
    if journal:
        status_html+="<p>Journal result: "+_text(journal["journal_result"])+"<br>Highwater: "+_text(journal["highwater"])+"<br>Checked: "+_stamp(result["observed_at"])+"</p>"
    if current:
        status_html+="<p>Current sequence <strong>"+_text(current["sequence"])+"</strong></p><dl>"+''.join("<dt>"+_text(k)+"</dt><dd>"+_text(v)+"</dd>" for k,v in sorted(current["components"].items()))+"</dl>"
    status_html+="<p class='muted'>Journal inspection only; live service health is not claimed.</p>"
    check_available=controller.profile.ci_policy is not None and current and not journal["blocked"] and not journal["pending"]
    update="<p>Periodic signed, approved-CI-only watcher; no Actions dispatch.</p>"
    if getattr(controller.profile,"recovery_sha",None):
        update+="<p>Independent original credential anchor and recovery generation review configured.</p>"
    update+=button("review","Review an early update check") if check_available else "<p>Reviewed CI policy or ready journal unavailable.</p>"
    if review:
        update+="<p>Review sequence "+_text(review["sequence"])+"<br>Manifest SHA-256: <code>"+_text(review["manifest_sha256"])+"</code></p><p>Queue one normal check within 30 seconds. This is not release activation approval.</p>"+button("confirm","Queue this check")+button("cancel","Cancel review")
    if getattr(controller,"recovery_plan_path",None) is not None:
        update+="<h3>Reviewed recovery update</h3><p>Fetch and verify the exact approved signed TEST candidate. Stage only; selection requires a separately reviewed operator profile. Each operation may take several minutes.</p>"
        if check_available and _show(controller,"recovery_available"):
            update+=button("recovery-review","Review recovery update")
            if recovery_review:
                update+="<dl>"+''.join("<dt>"+label+"</dt><dd><code>"+_text(recovery_review[key])+"</code></dd>" for label,key in (
                    ("Current manifest SHA-256","current"),("Candidate manifest SHA-256","target"),
                    ("Reviewed source continuity SHA-256","continuity")))+"</dl>"
                update+="<p>Stage the reviewed inert copy within 120 seconds. Existing data and active release remain unchanged.</p>"+button("recovery-confirm","Stage reviewed TEST recovery")+button("cancel","Cancel review")
        else:update+="<p>Exact independent review plan or ready journal unavailable.</p>"
    history=""
    if result:
        for row in result["wake_history"][-10:]:
            history+="<li>"+_text(row["status"])+(" · "+_text(row["result"]) if row.get("result") else "")+"</li>"
    update+="<h3>Recent check requests</h3><ul>"+(history or "<li>None recorded</li>")+"</ul>"
    watcher=_show(controller,"watcher_status")
    service="<p>Reviewed local user service. Not a live release health claim.</p>"
    if watcher:
        state=watcher["process_state"]
        service+="<p>Process state: <strong>"+_text(state)+"</strong><br>Enabled for user manager startup: "+("Yes" if watcher["boot_enabled"] else "No")+"</p>"
        if state in ("inactive","failed") and current and not journal["blocked"]:
            service+=button("start-watcher","Start approved-CI watcher")
        if state=="active":
            service+=button("stop-watcher","Stop watcher")
    else:
        service+="<p>Exact reviewed user service unavailable. One-time local setup remains separate.</p>"
    lab_html=""
    if getattr(controller,"lab_panel",None) is not None:
        lab_html="<section class='tile'><h2>Independent TEST database lab</h2><p>Create only new empty owning stores in an independently reviewed private lab. No current records copied or activated.</p>"+button("lab-review","Review new empty databases")
        if lab_result:
            lab_html+="<p>Latest verified lab: "+_text(lab_result["lab"])+"</p><dl>"+''.join("<dt>"+_text(k)+"</dt><dd>"+_text(v["owner"])+" · Migration "+_text(v["applied_migrations"])+" · "+_text(v["snapshot_bytes"])+" bytes</dd>" for k,v in sorted(lab_result["stores"].items()))+"</dl>"+button("lab-inspect","Recheck read-only lab")
            if getattr(controller.lab_panel,"key_path",None) is not None:lab_html+=button("lab-recovery-review","Review encrypted backup and isolated restore")
        if lab_review:
            if lab_review["kind"]=="create":
                lab_html+="<p>Review current sequence "+_text(lab_review["sequence"])+" and three new empty stores. No overwrite or activation.</p><dl>"+''.join("<dt>"+_text(k)+"</dt><dd>"+_text(v["service_version"])+" · migration "+_text(v["expected_migration"])+"</dd>" for k,v in sorted(lab_review["stores"].items()))+"</dl><p>Plan SHA-256: <code>"+_text(lab_review["plan_sha256"])+"</code></p>"+button("lab-confirm","Create new empty TEST lab")
            else:lab_html+="<p>Review backup and isolated restore of "+_text(lab_review["lab"])+". No active data import.</p><p>Source receipt SHA-256: <code>"+_text(lab_review["receipt_sha256"])+"</code></p>"+button("lab-recovery-confirm","Verify encrypted backup and isolated restore")
            lab_html+=button("cancel","Cancel review")
        lab_html+="</section>"
    details=""
    if section=="stores":
        details=store_status_panel(_show(controller,"stores"))
    elif section=="reports":
        snapshot=_show(controller,"reports")
        if not snapshot or snapshot["status"]=="unavailable":body="<p>Verified report snapshot unavailable.</p>"
        elif snapshot["status"]=="busy":body="<p>Report writer is busy. Refresh after the current operation.</p>"
        else:
            rows=snapshot["rows"]
            body="<p>Checked: "+_stamp(snapshot["observed_at"])+"</p>"
            body+=("<ul>"+''.join("<li>"+_text(row["occurred_at_utc"])+" · "+_text(row["code"])+" · "+
                _text(row["recovery"])+(" · sequence "+_text(row["release_sequence"]) if row["release_sequence"] is not None else "")+
                "</li>" for row in rows)+"</ul>" if rows else "<p>No release reports recorded.</p>")
        details="<section class='tile'><h2>Recent test logs (UTC)</h2>"+body+"<p class='muted'>Redacted outcomes only; not a live health report.</p></section>"
    return html_page(("<p role='status' class='notice'>"+_text(message)+"</p>" if message else "")+
        "<div class='grid'><section class='tile'><h2>Release status</h2>"+status_html+button("refresh","Refresh status")+"</section>"+
        "<section class='tile'><h2>Signed update checks</h2>"+update+"</section>"+
        "<section class='tile'><h2>Persistent watcher</h2>"+service+"</section>"+
        "<section class='tile'><h2>Database stores</h2><p>Inspect owning synthetic store continuity.</p><a class='button' href='/stores'>Verify store status</a></section>"+
        "<section class='tile'><h2>Update logs</h2><p>Bounded, redacted UTC outcome reports.</p><a class='button' href='/reports'>View reports</a></section>"+
        "<section class='tile'><h2>Local operator</h2><p>Separate account pairing and Master terminal sessions use the reviewed profile. No browser owner control. Closing this dashboard never stops the watcher.</p>"+_view_time(view_deadline,view_clock)+button("signout","Sign out")+"</section>"+lab_html+"</div>"+details)


class Dashboard(HTTPServer):
    def __init__(self,controller,*,clock=monotonic):
        self.controller,self.clock=controller,clock
        self.access=LocalAccess(clock=clock)
        self.review=None
        self.recovery_review=None
        self.lab_review=None;self.lab_result=None
        self.message=""
        super().__init__(("127.0.0.1",0),DashboardHandler)
        self.authority=f"127.0.0.1:{self.server_port}";self.origin="http://"+self.authority
        self.timeout=.25

    def handle_error(self,request,client_address):pass

    def active_review(self):
        if self.review and self.clock()<self.review[1]:return self.review[0]
        self.review=None
        return None

    def active_recovery_review(self):
        if self.recovery_review and self.clock()<self.recovery_review[1]:
            return self.recovery_review[0]
        self.recovery_review=None
        return None

    def active_lab_review(self):
        if self.lab_review and self.clock()<self.lab_review[1]:return self.lab_review[0]
        self.lab_review=None;return None

    def clear_reviews(self):
        self.review=self.recovery_review=self.lab_review=None


class DashboardHandler(TileHandler):
    def do_GET(self):
        if not self._local():return self._reply(403)
        if self.path not in ("/","/stores","/reports"):return self._reply(404)
        s=self.server
        if not s.access.active(self._cookie()):
            return self._reply(200,login_page()) if self.path=="/" else self._reply(403)
        if s.lab_result is not None:
            s.lab_result=_show(s.controller,"lab_inspect")
            if s.lab_result is None:s.message=DENIED
        return self._reply(200,render(s.controller,s.access.csrf,message=s.message,section=self.path[1:],
                                      review=s.active_review(),recovery_review=s.active_recovery_review(),lab_review=s.active_lab_review(),lab_result=s.lab_result,
                                      view_deadline=s.access.deadline,view_clock=s.clock))

    def do_POST(self):
        if not self._local(post=True):return self._reply(403)
        if self.path not in ("/signin","/action"):return self._reply(404)
        try:form=read_form(self.headers,self.rfile)
        except (ValueError,UnicodeError,TimeoutError):return self._reply(400)
        s=self.server;a=s.access
        if self.path=="/signin":
            if set(form)!={"code"} or not a.sign_in(form["code"]):return self._reply(403)
            return self._reply(303,cookie=f"lfc_local={a.session}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ACCESS_SECONDS}",redirect="/")
        if set(form)!={"action","csrf"} or not a.consume(self._cookie(),form["csrf"]):return self._reply(403)
        action=form["action"]
        if action=="signout":
            s.clear_reviews();s.lab_result=None;s.message="";a.sign_out()
            return self._reply(303,cookie="lfc_local=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",redirect="/")
        if action=="refresh":s.clear_reviews();s.message=""
        elif action=="cancel":s.clear_reviews();s.message="Review canceled."
        elif action=="review":
            s.clear_reviews()
            plan=_show(s.controller,"plan")
            s.review=(plan,s.clock()+REVIEW_SECONDS) if plan is not None else None
            s.message="Review the exact current release." if plan else DENIED
        elif action=="confirm":
            plan=s.active_review();s.clear_reviews()
            if plan is None:s.message="Review expired or unavailable. Request a fresh review."
            else:
                try:s.controller.request(plan["manifest_sha256"]);s.message="Early normal update check queued; not an activation authorization."
                except (OSError,ValueError,TypeError,KeyError,RuntimeError,TimeoutExpired):s.message="Check request not confirmed. Refresh status before retrying."
        elif action=="recovery-review":
            s.clear_reviews()
            plan=_show(s.controller,"recovery_preview")
            if plan and a.active(self._cookie()):
                s.recovery_review=(plan,s.clock()+RECOVERY_REVIEW_SECONDS)
                s.message="Review the verified copy and exact candidate. No activation."
            else:s.message=DENIED
        elif action=="recovery-confirm":
            plan=s.active_recovery_review();s.clear_reviews()
            if plan is None:s.message="Recovery review expired or unavailable. Request a fresh review."
            elif a.deadline-s.clock()<RECOVERY_OPERATION_SECONDS+20:
                s.message="Too little local session time remains for safe confirmation. Open a fresh console."
            else:
                try:
                    evidence=s.controller.recovery_stage(plan)
                    s.message="Inert TEST recovery staged. Independent generation evidence SHA-256: "+evidence+". No activation. Review a separate operator profile before selection."
                except (OSError,ValueError,TypeError,KeyError,RuntimeError,TimeoutExpired):
                    s.message="Recovery stage not confirmed. Refresh verified status before retrying."
        elif action in ("lab-review","lab-recovery-review"):
            s.clear_reviews()
            if getattr(s.controller,"lab_panel",None) is None:return self._reply(400)
            plan=_show(s.controller,"lab_preview" if action=="lab-review" else "lab_recovery_preview")
            if plan and a.active(self._cookie()):s.lab_review=(plan,s.clock()+RECOVERY_REVIEW_SECONDS);s.message="Review the exact independent TEST lab operation."
            else:s.message=DENIED
        elif action in ("lab-confirm","lab-recovery-confirm"):
            plan=s.active_lab_review();s.clear_reviews()
            expected="create" if action=="lab-confirm" else "backup-restore"
            if getattr(s.controller,"lab_panel",None) is None:return self._reply(400)
            if plan is None or plan.get("kind")!=expected:s.message="Lab review expired or unavailable. Request a fresh review."
            elif a.deadline-s.clock()<RECOVERY_OPERATION_SECONDS+20:s.message="Too little local session time remains. Open a fresh console."
            else:
                try:
                    if expected=="create":
                        s.lab_result=s.controller.lab_create(plan);s.message="New independent empty TEST lab verified. Current generation unchanged."
                    else:
                        s.controller.lab_recovery(plan);s.message="Encrypted backup and isolated restore verified. No active data import."
                except (OSError,ValueError,TypeError,KeyError,RuntimeError,TimeoutExpired):s.lab_result=None;s.message="Lab operation not confirmed. Recheck verified status."
        elif action=="lab-inspect":
            s.clear_reviews()
            if getattr(s.controller,"lab_panel",None) is None:return self._reply(400)
            s.lab_result=_show(s.controller,"lab_inspect");s.message="Read-only independent TEST lab verified." if s.lab_result else DENIED
        elif action in ("start-watcher","stop-watcher"):
            s.clear_reviews()
            try:
                state=s.controller.watcher_control(action.removesuffix("-watcher"))["process_state"]
                s.message="Observed watcher process state: "+state+". Release health is separate."
            except (OSError,ValueError,TypeError,KeyError,RuntimeError,TimeoutExpired):
                s.message="Watcher operation not confirmed. Refresh status before retrying."
        else:return self._reply(400)
        return self._reply(303,redirect="/")


def run_dashboard(path,profile,*,recovery_plan_path=None,recovery_plan_sha=None,lab_workspace=None,lab_profile_sha=None,lab_host_sha=None,lab_key_path=None,lab_key_sha=None,lab_plan_path=None,lab_plan_sha=None):
    with Dashboard(ProfileController(path,profile,recovery_plan_path=recovery_plan_path,
                                     recovery_plan_sha=recovery_plan_sha,lab_workspace=lab_workspace,lab_profile_sha=lab_profile_sha,lab_host_sha=lab_host_sha,lab_key_path=lab_key_path,lab_key_sha=lab_key_sha,lab_plan_path=lab_plan_path,lab_plan_sha=lab_plan_sha)) as server:
        print("Onsite private TEST profile dashboard:",server.origin,flush=True)
        print("One-use local operator code:",server.access.code,flush=True)
        try:
            while server.access.clock()<server.access.deadline:server.handle_request()
        except KeyboardInterrupt:pass
    return 0
