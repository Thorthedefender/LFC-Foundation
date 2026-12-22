from dataclasses import replace
import unittest

from lfc_foundation.identity import Principal
from lfc_foundation.permissions import Approval, Grant, ProviderPolicy, RequestScope, Resource, describe_vocabulary
from lfc_foundation.framework import Application, ComponentSpec, FrameworkError, OperationSpec
from lfc_foundation.config import Config

ACTOR="550e8400-e29b-41d4-a716-446655440000"
OTHER="00000000-0000-4000-8000-000000000001"
ORG="00000000-0000-4000-8000-000000000002"
E1="00000000-0000-4000-8000-000000000003"
E2="00000000-0000-4000-8000-000000000004"
RID="00000000-0000-4000-8000-000000000005"
DEPT="00000000-0000-4000-8000-000000000006"
APPROVAL="00000000-0000-4000-8000-000000000007"
SERVICE="00000000-0000-4000-8000-000000000008"
ORG2="00000000-0000-4000-8000-000000000009"
ISS="https://staff.synthetic.invalid"; ATT="https://attendee.synthetic.invalid"; SI="https://service.synthetic.invalid"
AUD="lfc-reg-api"; NOW=1000
CHECK="reg.badge.checkin"

def principal(action=CHECK,realm="staff",actor=ACTOR):
    return Principal(actor,{"staff":ISS,"attendee":ATT,"service":SI}[realm],"fixture-sub",AUD,realm,990,1100,(action,),realm=="staff")

def grant(action=CHECK,actor=ACTOR,realm="staff",**kwargs):
    return Grant(**({"actor_id":actor,"realm":realm,"organization_id":ORG,"event_id":E1,
        "action":action,"effect":"allow","expires_at":1100}|kwargs))

def resource(kind="badge",**kwargs):
    return Resource(**({"provider":"LFC-Reg-System","kind":kind,"organization_id":ORG,"event_id":E1,"id":RID}|kwargs))


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.p=ProviderPolicy("LFC-Reg-System",AUD,{"staff":ISS,"attendee":ATT,"service":SI})
        self.scope=RequestScope(ORG,E1)

    def decision(self,**overrides):
        args={"action":CHECK,"scope":self.scope,"resource":resource(),"principal":principal(),"grants":(grant(),),"now":NOW}
        args.update(overrides)
        return self.p.evaluate(**args)

    def test_master_registry_membership_is_not_a_privilege(self):
        with self.assertRaises(ValueError):
            ProviderPolicy("LFC-Thor-Master-Control-Panel","lfc-owner-api",{"staff":ISS})
        self.assertFalse(self.decision(action="owner.server.restart").allowed)

    def test_scoped_allow_and_no_default(self):
        self.assertTrue(self.decision().allowed)
        self.assertFalse(self.decision(grants=()).allowed)
        self.assertFalse(self.decision(action="reg.unknown").allowed)
        self.assertFalse(self.decision(now=-1).allowed)

    def test_cross_event_org_kind_provider(self):
        for overrides in [{"resource":resource(event_id=E2)},{"scope":RequestScope(ORG,E2)},
                          {"resource":resource(organization_id=ORG2)},{"resource":resource(kind="attendee")},
                          {"resource":resource(provider="LFC-Staff-System")},
                          {"grants":(grant(event_id=E2),)},{"grants":(grant(organization_id=ORG2),)}]:
            with self.subTest(overrides=overrides): self.assertFalse(self.decision(**overrides).allowed)

    def test_expedient_role_cannot_override_proof(self):
        examples=[replace(principal(),expires_at=NOW),replace(principal(),issued_at=NOW+1),
                  replace(principal(),issuer=ATT),replace(principal(),audience="another"),
                  replace(principal(),staff_assured=False),replace(principal(),scopes=("reg.finance.read",)),
                  principal(realm="attendee")]
        for v in examples:self.assertFalse(self.decision(principal=v).allowed)

    def test_matching_deny_wins_but_other_event_deny_does_not(self):
        self.assertEqual(self.decision(grants=(grant(),grant(effect="deny"))).code,"EXPLICIT_DENY")
        self.assertTrue(self.decision(grants=(grant(),grant(effect="deny",event_id=E2))).allowed)
        self.assertFalse(self.decision(grants=(grant(revoked=True),)).allowed)
        self.assertFalse(self.decision(grants=(grant(expires_at=NOW),)).allowed)

    def test_department_and_resource_restriction(self):
        g=grant(department_id=DEPT,resource_id=RID)
        self.assertFalse(self.decision(grants=(g,)).allowed)
        self.assertTrue(self.decision(grants=(g,),resource=resource(department_id=DEPT)).allowed)
        self.assertFalse(self.decision(grants=(g,),resource=resource(department_id=DEPT,id=OTHER)).allowed)

    def test_public_projection_only(self):
        action="reg.catalog.public"
        self.assertTrue(self.decision(action=action,principal=None,grants=(),resource=resource("catalog",published=True)).allowed)
        self.assertFalse(self.decision(action=action,principal=None,grants=(),resource=resource("catalog")).allowed)
        self.assertFalse(self.decision(principal=None,grants=()).allowed)

    def test_attendee_owner_only_with_explicit_deny(self):
        action="reg.order.read-self";p=principal(action=action,realm="attendee")
        r=resource("order",owner_actor_id=ACTOR)
        self.assertTrue(self.decision(action=action,resource=r,principal=p,grants=()).allowed)
        self.assertFalse(self.decision(action=action,resource=resource("order",owner_actor_id=OTHER),principal=p,grants=()).allowed)
        deny=grant(action=action,realm="attendee",effect="deny")
        self.assertFalse(self.decision(action=action,resource=r,principal=p,grants=(deny,)).allowed)

    def test_delegation_intersects(self):
        service=principal(realm="service",actor=SERVICE)
        delegated=grant(actor=SERVICE,realm="service")
        self.assertTrue(self.decision(delegated_service=service,service_grants=(delegated,)).allowed)
        for g in [(),(grant(actor=SERVICE,realm="service",event_id=E2),),(delegated,replace(delegated,effect="deny"))]:
            self.assertFalse(self.decision(delegated_service=service,service_grants=g).allowed)
        self.assertFalse(self.decision(delegated_service=service,service_grants=(delegated,),grants=()).allowed)
        self.assertFalse(self.decision(service_grants=(delegated,)).allowed)

    def test_service_only_scope(self):
        action="staff.event.reference"
        p=ProviderPolicy("LFC-Staff-System",AUD,{"service":SI})
        res=resource("event",provider="LFC-Staff-System")
        sv=principal(action=action,realm="service",actor=SERVICE)
        g=grant(action=action,realm="service",actor=SERVICE)
        self.assertTrue(p.evaluate(action,self.scope,res,sv,(g,),now=NOW).allowed)
        self.assertFalse(p.evaluate(action,self.scope,res,sv,(),now=NOW).allowed)

    def test_approval_condition_never_plain_allow(self):
        action="reg.refund.execute";p=principal(action=action);g=grant(action=action);r=resource("refund")
        args={"action":action,"principal":p,"grants":(g,),"resource":r}
        self.assertEqual(self.decision(**args).code,"APPROVAL_REQUIRED")
        a=Approval(APPROVAL,ACTOR,OTHER,ORG,E1,RID,action,1100,"approved")
        d=self.decision(**args,approval=a)
        self.assertFalse(d.allowed);self.assertTrue(d.require_approval_consume)
        for bad in (replace(a,approver_id=ACTOR),replace(a,event_id=E2),replace(a,state="consumed"),replace(a,expires_at=NOW)):
            self.assertEqual(self.decision(**args,approval=bad).code,"APPROVAL_REQUIRED")

    def test_unsafe_policy_input_denied_and_vocabulary_is_not_grant(self):
        self.assertFalse(self.decision(grants=None).allowed)
        self.assertFalse(self.decision(grants=[grant()]).allowed)
        self.assertFalse(self.decision(grants=(grant(),)*513).allowed)
        vocabulary=describe_vocabulary()
        self.assertFalse(vocabulary["role_templates_are_grants"])
        self.assertIn(CHECK,vocabulary["role_templates"]["registration-desk"])
        self.assertFalse(self.decision(grants=()).allowed)
        self.assertNotIn(ACTOR,str(self.decision().as_dict()))

    def test_framework_reference_denial_has_no_side_effect(self):
        app=Application(Config())
        class Store:
            def start(self,c):self.count=0
            def stop(self,c):pass
            def healthy(self,c):return True
        store=Store()
        app.add_component(ComponentSpec("store",store))
        s={"type":"object","properties":{},"required":[],"additionalProperties":False}
        def handler(ctx,payload):
            ctx.require("store").count+=1
            return {}
        app.add_operation(OperationSpec("checkin",("store",),
            lambda actor,payload:self.decision(principal=actor).allowed,handler,s,s))
        app.start()
        with self.assertRaises(FrameworkError):app.dispatch("checkin",{},principal(realm="attendee"))
        self.assertEqual(store.count,0)
        self.assertEqual(app.dispatch("checkin",{},principal()),{})
        self.assertEqual(store.count,1);app.stop()
