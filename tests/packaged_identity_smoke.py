import sys
if len(sys.argv)!=2:raise SystemExit("Expected package path.")
sys.path.insert(0,sys.argv[1])
from lfc_foundation.config import Config
from lfc_foundation.identity import TrustPolicy, SyntheticAuthority, SubjectBinding, IdentityValidator, IdentityError
ISS="https://staff.synthetic.invalid";AUD="synthetic-resource"
SUB="00000000-0000-4000-8000-000000000001";ACTOR="00000000-0000-4000-8000-000000000002"
p=TrustPolicy(ISS,AUD,"staff",staff_acr="urn:lfc:test:mfa")
a=SyntheticAuthority(Config(profile="test"),p,clock=lambda:1000)
class Dir:
    def resolve(self,issuer,subject):
        return SubjectBinding(ACTOR,"staff",True) if (issuer,subject)==(ISS,SUB) else None
pair=a.issue(SUB,"reg.read")
v=IdentityValidator(p,a,Dir(),clock=lambda:1000)
if v.authenticate(pair.access).actor_id!=ACTOR:raise SystemExit("Packaged identity fixture failed.")
a.revoke(pair.family_id)
try:v.authenticate(pair.access)
except IdentityError:print("Packaged identity proof and revocation fixture passed.")
else:raise SystemExit("Revoked fixture incorrectly accepted.")
