"""Distinct native owner identity is not a generic staff or attendee grant."""
import unittest
from lfc_foundation.config import Config
from lfc_foundation.identity import OwnerTrust,OwnerBinding,OwnerIdentityValidator,OwnerTestIssuer,IdentityError,Principal,SubjectBinding
from lfc_foundation.values import new_id

ISS="https://owner.synthetic.invalid"
WIN="lfc-owner-windows-api"
AND="lfc-owner-android-api"
MFA="urn:lfc:test:owner-mfa"


class OwnerIdentityTests(unittest.TestCase):
    def setUp(self):
        self.subject,self.actor=new_id(),new_id()
        self.now=1000
        self.trust=OwnerTrust(ISS,WIN,MFA)
        self.issuer=OwnerTestIssuer(Config(profile="test"),self.trust,clock=lambda:self.now)
        self.token=self.issuer.issue(self.subject,"owner.status.read owner.action.preview")
        parent=self
        class Directory:
            def resolve(self,issuer,subject):
                return OwnerBinding(parent.actor,True) if (issuer,subject)==(ISS,parent.subject) else None
        self.directory=Directory()
        self.validator=OwnerIdentityValidator(self.trust,self.issuer,self.directory,clock=lambda:self.now)

    def test_native_owner_is_not_staff_and_revoked(self):
        p=self.validator.authenticate(self.token)
        self.assertNotIsInstance(p,Principal)
        self.assertEqual(p.actor_id,self.actor);self.assertEqual(p.audience,WIN)
        self.assertTrue(p.step_up_fresh(self.now,60));self.assertFalse(p.step_up_fresh(self.now+61,60))
        self.issuer.revoke(self.token)
        with self.assertRaises(IdentityError):self.validator.authenticate(self.token)

    def test_wrong_client_realm_audience_assurance_and_expiry(self):
        claims=self.issuer.inspect(self.token)
        for override in ({"aud":AND},{"aud":[WIN,AND]},{"lfc_realm":"staff"},{"acr":"staff-mfa"},{"auth_time":699},{"iss":"https://staff.synthetic.invalid"},{"sub":new_id()},{"exp":1000}):
            class Inspect:
                def inspect(self,token):return {**claims,**override}
            with self.subTest(override=override),self.assertRaises(IdentityError):
                OwnerIdentityValidator(self.trust,Inspect(),self.directory,clock=lambda:self.now).authenticate(self.token)
        self.now=1300
        with self.assertRaises(IdentityError):self.validator.authenticate(self.token)

    def test_explicit_owner_binding_and_test_only(self):
        class StaffDirectory:
            def resolve(self,issuer,subject):return SubjectBinding(new_id(),"staff",True)
        with self.assertRaises(IdentityError):OwnerIdentityValidator(self.trust,self.issuer,StaffDirectory(),clock=lambda:self.now).authenticate(self.token)
        with self.assertRaises(IdentityError):OwnerTrust(ISS,"lfc-staff-api",MFA)
        with self.assertRaises(IdentityError):OwnerTestIssuer(Config(),self.trust)
