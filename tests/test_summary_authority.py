"""Exclusive owner-summary service identity and explicit provider scoped grants."""
from dataclasses import replace
import unittest
from lfc_foundation.config import Config
from lfc_foundation.identity import TrustPolicy,SyntheticAuthority,SubjectBinding,IdentityError
from lfc_foundation.permissions import OwnerSummaryAuthority,SUMMARY_LANES,Grant,ROLE_TEMPLATES
from lfc_foundation.values import new_id

class SummaryTests(unittest.TestCase):
    def test_exclusive_service_scope(self):
        for provider,(aud,action) in SUMMARY_LANES.items():
            subject,actor,org,event,other=(new_id() for _ in range(5));now=[1000]
            config=Config(profile="test");trust=TrustPolicy("https://summary.synthetic.invalid",aud,"service")
            issuer=SyntheticAuthority(config,trust,clock=lambda:now[0]);token=issuer.issue(subject,action).access
            class Directory:
                def resolve(self,iss,sub):return SubjectBinding(actor,"service",True) if (iss,sub)==(trust.issuer,subject) else None
            grant=Grant(actor,"service",org,event,action,"allow",1100)
            def authority(grants=(grant,),introspector=issuer):
                return OwnerSummaryAuthority(config,provider,trust,introspector,Directory(),grants,clock=lambda:now[0])
            self.assertEqual(authority().require(token,org,event).actor_id,actor)
            for auth,o,e in ((authority(()),org,event),(authority(),org,other),(authority((grant,replace(grant,effect="deny"))),org,event)):
                with self.assertRaises(IdentityError):auth.require(token,o,e)
            class Multi:
                def inspect(self,value):
                    row=issuer.inspect(value);row["aud"]=[aud,"lfc-owner-windows-api"];return row
            with self.assertRaises(IdentityError):authority(introspector=Multi()).require(token,org,event)
            now[0]=1100
            with self.assertRaises(IdentityError):authority().require(token,org,event)
            self.assertFalse(any(action in actions for actions in ROLE_TEMPLATES.values()))
            with self.assertRaises(ValueError):OwnerSummaryAuthority(config,provider,trust,issuer,Directory(),(replace(grant,realm="staff"),))
