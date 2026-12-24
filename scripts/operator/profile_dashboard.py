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
from uuid import uuid4
import re

from bench_profile import load_profile
from recovery_dashboard_plan import load_plan
from benchctl import command,ROOT
from profile_service import service_command
from bench_update.operator_status import _locked,_root
from bench_update.reports import BenchReportLog,MAX_REPORTS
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
    def __init__(self,path,profile,*,recovery_plan_path=None,recovery_plan_sha=None):
        self.path=Path(path).absolute()
        self.profile=profile
        if (recovery_plan_path is None)!=(recovery_plan_sha is None):
            raise ReleaseError("Independent recovery review plan and digest required together")
        self.recovery_plan_path=recovery_plan_path
        self.recovery_plan_sha=recovery_plan_sha
        if recovery_plan_path is not None:self._recovery_plan()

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
        return self._run("generation-status")

    def watcher_status(self):
        return service_command(self.path,self._profile(),"service-status")

    def watcher_control(self,operation):
        if operation not in ("start","stop"):raise ReleaseError("Unknown TEST watcher operation")
        return service_command(self.path,self._profile(),"service-"+operation)

    def reports(self):
        profile=self._profile()
        root=profile.bench_root/"cache"/"reports"
        try:root.lstat()
        except FileNotFoundError:return []
        root=_root(root)
        lock=root/".report.lock"
        try:lock.lstat()
        except FileNotFoundError:
            if any(root.iterdir()):raise ReleaseError("Report lock missing")
            return []
        with _locked(lock):
            rows=BenchReportLog(root)._records()
            if len(rows)>MAX_REPORTS:raise ReleaseError("Report limit exceeded")
            return [{key:r[3][key] for key in ("occurred_at_utc","component","result","code","recovery")} for r in rows[-20:]]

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


def render(controller,csrf,*,message="",section="status",review=None,recovery_review=None):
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
    details=""
    if section=="stores":
        info=_show(controller,"stores")
        details="<section class='tile'><h2>Database store verification</h2>"+("<p>"+_text(info["status"])+" · sequence "+_text(info["current_sequence"])+"</p><p>Selected migrated generation: "+("Yes" if info["selected_migrated_generation"] else "No")+"</p>"+("<p>Exact recovery generation selected.</p>" if info.get("selected_recovery_generation") else "")+"<p>Read-only verified store identity; no live query, change or migration.</p>" if info else "<p>Store evidence unavailable or test session busy.</p>")+"</section>"
    elif section=="reports":
        rows=_show(controller,"reports")
        details="<section class='tile'><h2>Recent test logs (UTC)</h2>"+("<ul>"+''.join("<li>"+_text(row["occurred_at_utc"])+" · "+_text(row["code"])+" · "+_text(row["recovery"])+"</li>" for row in rows)+"</ul>" if rows else "<p>No reports available, or verification busy.</p>")+"</section>"
    return html_page(("<p role='status' class='notice'>"+_text(message)+"</p>" if message else "")+
        "<div class='grid'><section class='tile'><h2>Release status</h2>"+status_html+button("refresh","Refresh status")+"</section>"+
        "<section class='tile'><h2>Signed update checks</h2>"+update+"</section>"+
        "<section class='tile'><h2>Persistent watcher</h2>"+service+"</section>"+
        "<section class='tile'><h2>Database stores</h2><p>Inspect owning synthetic store continuity.</p><a class='button' href='/stores'>Verify store status</a></section>"+
        "<section class='tile'><h2>Update logs</h2><p>Bounded, redacted UTC outcome reports.</p><a class='button' href='/reports'>View reports</a></section>"+
        "<section class='tile'><h2>Local operator</h2><p>Separate account pairing and Master terminal sessions use the reviewed profile. No browser owner control. Closing this dashboard never stops the watcher.</p>"+button("signout","Sign out")+"</section></div>"+details)


class Dashboard(HTTPServer):
    def __init__(self,controller,*,clock=monotonic):
        self.controller,self.clock=controller,clock
        self.access=LocalAccess(clock=clock)
        self.review=None
        self.recovery_review=None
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

    def clear_reviews(self):
        self.review=self.recovery_review=None


class DashboardHandler(TileHandler):
    def do_GET(self):
        if not self._local():return self._reply(403)
        if self.path not in ("/","/stores","/reports"):return self._reply(404)
        s=self.server
        if not s.access.active(self._cookie()):
            return self._reply(200,login_page()) if self.path=="/" else self._reply(403)
        return self._reply(200,render(s.controller,s.access.csrf,message=s.message,section=self.path[1:],
                                      review=s.active_review(),recovery_review=s.active_recovery_review()))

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
            s.clear_reviews();s.message="";a.sign_out()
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
        elif action in ("start-watcher","stop-watcher"):
            s.clear_reviews()
            try:
                state=s.controller.watcher_control(action.removesuffix("-watcher"))["process_state"]
                s.message="Observed watcher process state: "+state+". Release health is separate."
            except (OSError,ValueError,TypeError,KeyError,RuntimeError,TimeoutExpired):
                s.message="Watcher operation not confirmed. Refresh status before retrying."
        else:return self._reply(400)
        return self._reply(303,redirect="/")


def run_dashboard(path,profile,*,recovery_plan_path=None,recovery_plan_sha=None):
    with Dashboard(ProfileController(path,profile,recovery_plan_path=recovery_plan_path,
                                     recovery_plan_sha=recovery_plan_sha)) as server:
        print("Onsite private TEST profile dashboard:",server.origin,flush=True)
        print("One-use local operator code:",server.access.code,flush=True)
        try:
            while server.access.clock()<server.access.deadline:server.handle_request()
        except KeyboardInterrupt:pass
    return 0
