"""Versioned action vocabulary; role templates are not assignments."""
from dataclasses import dataclass, asdict
from types import MappingProxyType

POLICY_VERSION="lfc-permissions-v1"


@dataclass(frozen=True)
class Action:
    provider:str
    resource_type:str
    realms:tuple[str,...]
    public:bool=False
    self_owned:bool=False
    approval_required:bool=False


_staff="LFC-Staff-System"
_reg="LFC-Reg-System"
_web="LFC-Website"
_staff_only=("staff",)
VOCABULARY=MappingProxyType({
 "staff.event.public": Action(_staff,"event",(),public=True),
 "staff.event.reference": Action(_staff,"event",("service",)),
 "staff.owner-summary.read": Action(_staff,"owner-summary",("service",)),
 "staff.program.public": Action(_staff,"program",(),public=True),
 "staff.event.publish": Action(_staff,"event",_staff_only),
 "staff.membership.read": Action(_staff,"membership",_staff_only),
 "staff.membership.grant": Action(_staff,"membership",_staff_only,approval_required=True),
 "staff.membership.revoke": Action(_staff,"membership",_staff_only),
 "staff.shift.read": Action(_staff,"shift",_staff_only),
 "staff.shift.manage": Action(_staff,"shift",_staff_only),
 "staff.program.manage": Action(_staff,"program",_staff_only),
 "staff.inventory.manage": Action(_staff,"inventory",_staff_only),
 "staff.incident.read": Action(_staff,"incident",_staff_only),
 "staff.incident.manage": Action(_staff,"incident",_staff_only),
 "staff.vendor.manage": Action(_staff,"vendor",_staff_only),
 "reg.catalog.public": Action(_reg,"catalog",(),public=True),
 "reg.catalog.manage": Action(_reg,"catalog",_staff_only),
 "reg.attendee.read-self": Action(_reg,"attendee",("attendee",),self_owned=True),
 "reg.order.read-self": Action(_reg,"order",("attendee",),self_owned=True),
 "reg.attendee.lookup": Action(_reg,"attendee",_staff_only),
 "reg.registration.manage": Action(_reg,"registration",_staff_only),
 "reg.badge.checkin": Action(_reg,"badge",_staff_only),
 "reg.badge.reprint": Action(_reg,"badge",_staff_only),
 "reg.finance.read": Action(_reg,"financial-report",_staff_only),
 "reg.owner-summary.read": Action(_reg,"owner-summary",("service",)),
 "reg.refund.request": Action(_reg,"refund",_staff_only),
 "reg.refund.execute": Action(_reg,"refund",_staff_only,approval_required=True),
 "reg.export.private": Action(_reg,"export",_staff_only,approval_required=True),
 "website.content.public": Action(_web,"page",(),public=True),
 "website.content.edit": Action(_web,"page",_staff_only),
 "website.content.publish": Action(_web,"page",_staff_only),
})
ROLE_TEMPLATES=MappingProxyType({
 "registration-desk":("reg.attendee.lookup","reg.badge.checkin"),
 "badge-operator":("reg.badge.reprint",),
 "event-director":("staff.event.publish","staff.program.manage","staff.shift.read"),
 "department-lead":("staff.shift.read","staff.shift.manage","staff.inventory.manage"),
 "safety-handler":("staff.incident.read","staff.incident.manage"),
 "finance-requester":("reg.finance.read","reg.refund.request"),
 "finance-executor":("reg.finance.read","reg.refund.execute"),
 "editor":("website.content.edit",),
 "publisher":("website.content.publish",),
})


def describe_vocabulary():
    return {"version":POLICY_VERSION,"actions":{k:asdict(v) for k,v in VOCABULARY.items()},
            "role_templates":dict(ROLE_TEMPLATES),
            "role_templates_are_grants":False}
