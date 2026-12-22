import sys
if len(sys.argv)!=2:raise SystemExit("Expected package path.")
sys.path.insert(0,sys.argv[1])
from lfc_foundation.identity import Principal
from lfc_foundation.permissions import Grant, ProviderPolicy, RequestScope, Resource
a="550e8400-e29b-41d4-a716-446655440000";org="00000000-0000-4000-8000-000000000001";event="00000000-0000-4000-8000-000000000002"
rid="00000000-0000-4000-8000-000000000003";iss="https://staff.synthetic.invalid";action="reg.badge.checkin"
p=ProviderPolicy("LFC-Reg-System","demo",{"staff":iss})
identity=Principal(a,iss,"fixture","demo","staff",990,1100,(action,),True)
res=Resource("LFC-Reg-System","badge",org,event,rid)
scope=RequestScope(org,event);g=Grant(a,"staff",org,event,action,"allow",1100)
if not p.evaluate(action,scope,res,identity,(g,),now=1000).allowed:raise SystemExit("Expected scoped allow.")
if p.evaluate(action,scope,res,identity,(),now=1000).allowed:raise SystemExit("Unexpected implicit allow.")
print("Packaged permission allow/deny passed.")
