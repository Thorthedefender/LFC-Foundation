from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import unittest
from lfc_foundation.config import Config
from lfc_foundation.identity import AuthorizationFlowStore, SyntheticAuthority, TrustPolicy, IdentityError, IdentityValidator, SubjectBinding
from lfc_foundation.identity.flow import pkce_challenge

ISS="https://staff.synthetic.invalid"
REDIRECT="https://website.synthetic.invalid/callback"
AUD="lfc-reg-api"
SUB="00000000-0000-4000-8000-000000000001"
ACTOR="00000000-0000-4000-8000-000000000002"


class Clock:
    def __init__(self):self.now=1000
    def __call__(self):return self.now


class Directory:
    def resolve(self,issuer,subject):
        return SubjectBinding(ACTOR,"staff",True) if (issuer,subject)==(ISS,SUB) else None


class SessionTests(unittest.TestCase):
    def flow(self,clock=None,**kwargs):
        return AuthorizationFlowStore(Config(profile="test"),ISS,REDIRECT,clock=clock or Clock(),**kwargs)

    def test_pkce_standard_vector_and_binding(self):
        verifier="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        self.assertEqual(pkce_challenge(verifier),"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        flow=self.flow()
        start=flow.begin();proof=flow.consume(start.state,ISS,REDIRECT)
        self.assertEqual(pkce_challenge(proof.verifier),start.challenge)
        self.assertEqual(proof.nonce,start.nonce)
        self.assertNotIn(start.state,repr(start)); self.assertNotIn(proof.verifier,repr(proof))
        with self.assertRaises(IdentityError):flow.consume(start.state,ISS,REDIRECT)

    def test_wrong_binding_consumes_and_expiry_capacity(self):
        clock=Clock();flow=self.flow(clock,ttl_seconds=10,capacity=1)
        state=flow.begin().state
        with self.assertRaises(IdentityError):flow.begin()
        with self.assertRaises(IdentityError):flow.consume(state,ISS,"https://other.synthetic.invalid/return")
        with self.assertRaises(IdentityError):flow.consume(state,ISS,REDIRECT)
        state=flow.begin().state;clock.now+=10
        with self.assertRaises(IdentityError):flow.consume(state,ISS,REDIRECT)
        self.assertIsNotNone(flow.begin())

    def synthetic(self,clock=None):
        return SyntheticAuthority(Config(profile="test"),TrustPolicy(ISS,AUD,"staff",staff_acr="urn:lfc:test:mfa"),clock=clock or Clock())

    def test_synthetic_only(self):
        with self.assertRaises(IdentityError):SyntheticAuthority(Config(),TrustPolicy(ISS,AUD,"attendee"))
        with self.assertRaises(IdentityError):AuthorizationFlowStore(Config(profile="production"),ISS,REDIRECT)
        with self.assertRaises(IdentityError):self.synthetic().issue("real-person-like-id")

    def test_expiry_revocation_and_refresh_replay(self):
        clock=Clock();policy=TrustPolicy(ISS,AUD,"staff",staff_acr="urn:lfc:test:mfa")
        authority=self.synthetic(clock);pair=authority.issue(SUB,"reg.read")
        validator=IdentityValidator(policy,authority,Directory(),clock=clock)
        self.assertEqual(validator.authenticate(pair.access).actor_id,ACTOR)
        self.assertNotIn(pair.access,repr(pair))
        new=authority.refresh(pair.refresh)
        self.assertTrue(authority.inspect(new.access)["active"])
        with self.assertRaises(IdentityError) as e:authority.refresh(pair.refresh)
        self.assertEqual(e.exception.code,"REFRESH_REPLAY")
        self.assertFalse(authority.inspect(pair.access)["active"])
        self.assertFalse(authority.inspect(new.access)["active"])
        another=authority.issue(SUB);clock.now+=600
        self.assertFalse(authority.inspect(another.access)["active"])
        authority.revoke(another.family_id)
        with self.assertRaises(IdentityError):authority.refresh(another.refresh)

    def test_concurrent_refresh_replay(self):
        authority=self.synthetic();pair=authority.issue(SUB);gate=Barrier(2)
        def worker():
            gate.wait(timeout=2)
            try:return authority.refresh(pair.refresh)
            except IdentityError as e:return e.code
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=[x.result(timeout=4) for x in [pool.submit(worker),pool.submit(worker)]]
        self.assertIn("REFRESH_REPLAY",results)
        success=next(x for x in results if not isinstance(x,str))
        self.assertFalse(authority.inspect(success.access)["active"])

    def test_refresh_absolute_expiry(self):
        clock=Clock();a=self.synthetic(clock);pair=a.issue(SUB)
        clock.now+=3599;new=a.refresh(pair.refresh)
        clock.now+=1
        with self.assertRaises(IdentityError):a.refresh(new.refresh)
