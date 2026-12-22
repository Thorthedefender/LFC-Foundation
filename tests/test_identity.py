from copy import deepcopy
import json
import unittest
from urllib.parse import parse_qs
from lfc_foundation.communication import Response
from lfc_foundation.identity import (IdentityError, TrustPolicy, SubjectBinding, IdentityValidator,
    HttpsIntrospectionClient, build_introspection_request, parse_introspection_response)

ACTOR="550e8400-e29b-41d4-a716-446655440000"
SUB="00000000-0000-4000-8000-000000000001"
ISS="https://staff.synthetic.invalid"
AUD="lfc-reg-api"
NOW=100000
TOKEN="SYNTHETIC-access-token-never-log"


def policy():
    return TrustPolicy(ISS,AUD,"staff",staff_acr="urn:lfc:synthetic:mfa")


def claims():
    return {"active":True,"iss":ISS,"sub":SUB,"aud":[AUD],"token_type":"Bearer",
            "iat":NOW-5,"exp":NOW+300,"scope":"reg.read reg.checkin",
            "acr":"urn:lfc:synthetic:mfa","auth_time":NOW-100,
            "roles":["superuser"],"email":"synthetic@example.invalid"}


class Stub:
    def __init__(self,c):self.claims=c;self.calls=0
    def inspect(self,t):self.calls+=1;return deepcopy(self.claims)


class Directory:
    def __init__(self,b):self.b=b
    def resolve(self,issuer,subject):return self.b if issuer==ISS and subject==SUB else None


class IdentityTests(unittest.TestCase):
    def validator(self,data=None,binding=None):
        return IdentityValidator(policy(),Stub(claims() if data is None else data),
            Directory(SubjectBinding(ACTOR,"staff",True) if binding is None else binding),clock=lambda:NOW)

    def test_valid_bound_staff_proof_has_no_role_grant(self):
        principal=self.validator().authenticate(TOKEN)
        self.assertEqual(principal.actor_id,ACTOR)
        self.assertTrue(principal.staff_assured)
        self.assertEqual(principal.scopes,("reg.checkin","reg.read"))
        self.assertFalse(hasattr(principal,"roles"))
        self.assertNotIn(SUB,repr(principal));self.assertNotIn(ACTOR,repr(principal))

    def test_reject_claim_forgery_and_time(self):
        cases=[({"active":1},"TOKEN_INACTIVE"),({"iss":"https://attendee.synthetic.invalid"},"TRUST_MISMATCH"),
               ({"aud":"another-api"},"TRUST_MISMATCH"),({"token_type":"ID"},"TRUST_MISMATCH"),
               ({"exp":NOW},"TOKEN_EXPIRED"),({"nbf":NOW+1},"TOKEN_EXPIRED"),({"iat":NOW+1},"TOKEN_EXPIRED"),
               ({"exp":NOW+601},"TOKEN_EXPIRED"),({"iat":True},"CLAIMS_INVALID"),({"scope":"reg.read reg.read"},"CLAIMS_INVALID"),
               ({"acr":"untrusted"},"STAFF_ASSURANCE"),({"auth_time":NOW-30000},"STAFF_ASSURANCE"),
               ({"auth_time":NOW},"STAFF_ASSURANCE")]
        for patch,code in cases:
            data=claims();data.update(patch)
            with self.subTest(patch=patch):
                with self.assertRaises(IdentityError) as e:self.validator(data).authenticate(TOKEN)
                self.assertEqual(e.exception.code,code);self.assertNotIn(TOKEN,str(e.exception))

    def test_wrong_subject_or_inactive_mapping(self):
        data=claims();data["sub"]="other"
        with self.assertRaises(IdentityError):self.validator(data).authenticate(TOKEN)
        for b in (SubjectBinding(ACTOR,"staff",False),SubjectBinding(ACTOR,"attendee",True)):
            with self.assertRaises(IdentityError) as e:self.validator(binding=b).authenticate(TOKEN)
            self.assertEqual(e.exception.code,"SUBJECT_DENIED")

    def test_no_cached_active_proof(self):
        fake=Stub(claims())
        v=IdentityValidator(policy(),fake,Directory(SubjectBinding(ACTOR,"staff",True)),clock=lambda:NOW)
        v.authenticate(TOKEN)
        fake.claims={"active":False}
        with self.assertRaises(IdentityError):v.authenticate(TOKEN)
        self.assertEqual(fake.calls,2)

    def test_attendee_does_not_acquire_staff_assurance(self):
        p=TrustPolicy(ISS,AUD,"attendee")
        principal=IdentityValidator(p,Stub(claims()),Directory(SubjectBinding(ACTOR,"attendee",True)),clock=lambda:NOW).authenticate(TOKEN)
        self.assertFalse(principal.staff_assured);self.assertEqual(principal.realm,"attendee")

    def test_invalid_trust_configuration(self):
        for p in (lambda:TrustPolicy("http://outside.invalid",AUD,"staff",staff_acr="mfa"),
                  lambda:TrustPolicy(ISS,AUD,"staff"), lambda:TrustPolicy(ISS,AUD,"attendee",staff_acr="mfa")):
            with self.assertRaises(IdentityError):p()
        for endpoint in ("http://127.0.0.1/introspect","https://u:p@outside.invalid/introspect","https://outside.invalid/introspect?x=1","https://outside.invalid"):
            with self.assertRaises(IdentityError):HttpsIntrospectionClient(endpoint,lambda:"SYNTHETIC")

    def test_rfc7662_protocol_shape_and_safe_errors(self):
        request=build_introspection_request("/introspect",TOKEN,"SYNTHETIC-service-credential")
        self.assertEqual(request.method,"POST")
        self.assertEqual(request.headers["content-type"],"application/x-www-form-urlencoded")
        self.assertEqual(parse_qs(request.body.decode()),{"token":[TOKEN],"token_type_hint":["access_token"]})
        self.assertNotIn(TOKEN,repr(request))
        self.assertNotIn("credential",repr(request))
        with self.assertRaises(IdentityError):build_introspection_request("/introspect",TOKEN,TOKEN)
        r=Response(200,{"content-type":"application/json"},json.dumps(claims()).encode())
        self.assertEqual(parse_introspection_response(r)["sub"],SUB)
        for r in (Response(401,{},b"synthetic-token"),Response(200,{"content-type":"text/plain"},b"secret"),
                  Response(200,{"content-type":"application/json"},b'{"active":true,"active":false}'),
                  Response(200,{"content-type":"application/json"},b'{"active":1}')):
            with self.assertRaises(IdentityError) as e:parse_introspection_response(r)
            self.assertNotIn("synthetic-token",str(e.exception))
