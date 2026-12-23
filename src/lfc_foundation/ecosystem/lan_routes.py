"""Explicit request scope for synthetic native-only private bench listeners."""
from dataclasses import dataclass
from re import fullmatch
from ..values import parse_id

ATTENDEE=frozenset("onboard session-open session-close profile-current recovery-begin recovery-complete order-lines profile-create reserve cart-create cart-add cart-remove checkout test-payment badge-issue history receipt".split())
ANDROID_STAFF=frozenset("session-info shifts shift-apply desk program-admin vendor-admin operations-dashboard task-advance".split())
ANDROID_STAFF_ONLY=frozenset(("program-admin","vendor-admin","operations-dashboard","task-advance"))
WINDOWS_HR=frozenset(("hr-roster","hr-personnel-label","hr-shift-review","hr-identity-roster","hr-invite-request","hr-invite-approve","hr-invite-issue","hr-offboard","hr-attendance-roster","hr-attendance-transition","hr-department-roster","hr-department-preview","hr-department-confirm","hr-role-roster","hr-role-preview","hr-role-request","hr-role-review","hr-role-approve","hr-role-commit"))
WINDOWS_STAFF=frozenset("directory shifts shift-create shift-assign shift-apply shift-review room-create panel-apply panel-review panel-schedule panel-publish panel-cancel vendor-pool vendor-apply vendor-review vendor-publish vendor-cancel invite-request invite-approve invite-issue session-info event-publish offboard program-admin vendor-admin incident-report incident-read incident-queue incident-transition desk finance vendor-verify".split())|WINDOWS_HR
OWNER=frozenset("enroll session-open session-status step-up session-close revoke targets-list target-status server-preview server-approve server-execute server-diagnostics server-config-preview app-status app-preview app-approve app-execute db-status db-preview db-approve db-execute summary-status update-status".split())
LOGISTICS=frozenset("item-create equipment-checkout equipment-return task-create task-advance announcement-publish announcement-retract".split())
OFFLINE=frozenset("enroll lease sync revoke".split())
LANES=frozenset(("android-attendee","android-staff","windows-staff","android-offline","windows-offline",
                 "android-owner","windows-owner","staff-public","website-public","windows-logistics"))

@dataclass(frozen=True)
class RequestRoute:
    proof: str  # none, single, optional-paired, paired
    content_type: str
    response_limit: int

@dataclass(frozen=True)
class BenchLane:
    lane: str
    org: str
    event: str
    device: str|None=None

    def __post_init__(self):
        if type(self.lane) is not str or self.lane not in LANES:
            raise ValueError("Unknown native test lane.")
        parse_id(self.org); parse_id(self.event)
        if self.lane.endswith("-owner") or self.lane.endswith("-offline"):
            parse_id(self.device)
        elif self.device is not None:
            raise ValueError("Device belongs only to owner or offline lane.")

    def route(self,method,path):
        """Map only exact typed scoped paths. No rewrite, redirect or arbitrary upstream."""
        if type(path) is not str or len(path)>512 or type(method) is not str:
            return None
        scope=f"/v1/orgs/{self.org}/events/{self.event}"
        def command(prefix,allowed):
            return path.startswith(prefix) and path[len(prefix):] in allowed
        if method=="GET":
            if self.lane=="windows-logistics" and path=="/staff"+scope+"/logistics/dashboard":
                return RequestRoute("single","application/json",262144)
            if self.lane=="android-attendee" and path=="/public"+scope+"/catalog":
                return RequestRoute("none","application/json",262144)
            if self.lane=="staff-public" and path in (f"/public/v1/events/{self.event}/program",f"/public/v1/events/{self.event}/vendors"):
                return RequestRoute("none","application/json",262144)
            if self.lane=="website-public":
                if path=="/public"+scope+"/content":
                    return RequestRoute("none","application/json",262144)
                prefix=f"/events/{self.org}/{self.event}/media/"
                if path.startswith(prefix) and path.endswith(".png"):
                    try:parse_id(path[len(prefix):-4])
                    except ValueError:return None
                    return RequestRoute("none","image/png",8*1024*1024)
            return None
        if method!="POST":return None
        if self.lane=="android-attendee" and command("/android-attendee"+scope+"/registration/",ATTENDEE):
            return RequestRoute("single","application/json",262144)
        if self.lane=="windows-logistics" and command("/staff"+scope+"/logistics/",LOGISTICS):
            return RequestRoute("single","application/json",262144)
        if self.lane in ("android-staff","windows-staff"):
            prefix="/android-staff" if self.lane=="android-staff" else "/staff"
            commands=ANDROID_STAFF if self.lane=="android-staff" else WINDOWS_STAFF
            if command(prefix+scope+"/console/",commands):
                proof="single" if (self.lane=="android-staff" and command(prefix+scope+"/console/",ANDROID_STAFF_ONLY)) or (self.lane=="windows-staff" and command(prefix+scope+"/console/",WINDOWS_HR)) else "optional-paired"
                return RequestRoute(proof,"application/json",262144)
        if self.lane in ("android-offline","windows-offline"):
            prefix="/android-staff" if self.lane=="android-offline" else "/staff"
            if command(prefix+scope+f"/offline-console/{self.device}/",OFFLINE):
                return RequestRoute("paired","application/json",262144)
        if self.lane in ("android-owner","windows-owner"):
            client=self.lane.split("-")[0]
            if command(f"/owner/v1/{client}/orgs/{self.org}/events/{self.event}/devices/{self.device}/",OWNER):
                return RequestRoute("single","application/json",262144)
        return None
