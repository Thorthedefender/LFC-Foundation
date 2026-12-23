"""Actual shared-event private HTTPS Website rendering and protected route denial."""
from http.client import HTTPSConnection
from urllib.parse import urlsplit
from lfc_foundation.security import TlsClientPolicy

def verify_website(state):
    gateway=state["gateway"];site=urlsplit(state["public_website_origin"])
    assert site.hostname==urlsplit(gateway.origin).hostname and site.port!=urlsplit(gateway.origin).port
    context=TlsClientPolicy(ca_file=gateway.certificate.with_suffix(".pem")).context()
    def fetch(path,method="GET",headers=None):
        conn=HTTPSConnection(site.hostname,site.port,context=context,timeout=5)
        try:
            conn.request(method,path,headers=headers or {})
            response=conn.getresponse();return response.status,response.read(),response.getheader("Content-Type")
        finally:conn.close()
    for path,expected in (("/",b"Louisiana"),("/schedule",b"Welcome panel"),("/registration",b"Synthetic weekend pass"),("/vendors",b"Synthetic artist")):
        status,body,kind=fetch(path);assert status==200 and expected in body and kind.startswith("text/html"),(path,status)
    for path in ("/staff","/attendee","/__fixture/signin","/owner","/healthz","/readyz"):
        assert fetch(path)[0]==403,path
    assert fetch("/",method="POST")[0]==403
    assert fetch("/",headers={"Host":"evil.invalid"})[0]==403
    assert fetch("/",headers={"Origin":"https://evil.invalid"})[0]==403
    print("Actual public Website on separate shared-event private HTTPS presentation origin, current schedule/catalog/vendors rendered, protected paths/mutations and wrong Host/Origin denied.")
