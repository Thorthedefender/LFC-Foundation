import sys
if len(sys.argv)!=2:raise SystemExit("Expected package path.")
sys.path.insert(0,sys.argv[1])
from lfc_foundation.communication import ApiClient, Response
class Fixture:
    def send(self,request,timeout):
        return Response(200,{"content-type":"application/json","x-correlation-id":request.headers["x-correlation-id"]},b'{"ok":true}')
result=ApiClient(Fixture()).request("GET","/synthetic")
if result.value!={"ok":True} or result.attempts!=1:raise SystemExit("Packaged client failed.")
print("Packaged communication contract passed.")
