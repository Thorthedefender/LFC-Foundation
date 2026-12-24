"""HTTPS browser forms over selected persistent owning Reg database."""
from http.client import HTTPSConnection
from urllib.parse import urlencode,urlsplit
from html.parser import HTMLParser
from lfc_foundation.security import TlsClientPolicy


class FormParser(HTMLParser):
    def __init__(self):
        super().__init__();self.nonces=[]
    def handle_starttag(self,tag,attrs):
        values=dict(attrs)
        if tag=="input" and values.get("name")=="csrf":self.nonces.append(values["value"])


def verify_browser(site,handle,password,profile,order,native_token,native,*,combined=False):
    endpoint=urlsplit(site["origin"])
    context=TlsClientPolicy(ca_file=site["certificate"].with_suffix(".pem")).context()
    def request(path,form=None,cookie=None,status=200,origin=None):
        headers={}
        if cookie:headers["Cookie"]=cookie
        raw=None
        if form is not None:
            headers["Content-Type"]="application/x-www-form-urlencoded"
            headers["Origin"]=site["origin"] if origin is None else origin
            raw=urlencode(form).encode()
        conn=HTTPSConnection(endpoint.hostname,endpoint.port,context=context,timeout=10)
        try:
            conn.request("GET" if form is None else "POST",path,body=raw,headers=headers)
            res=conn.getresponse();data=res.read()
            assert res.status==status,(path,res.status,status)
            return data.decode("utf-8"),dict(res.headers)
        finally:conn.close()
    def nonce(html):
        parser=FormParser();parser.feed(html)
        assert parser.nonces
        return parser.nonces[0]
    def login(pw):
        page,_=request("/attendee/signin")
        _,headers=request("/attendee/signin",{"csrf":nonce(page),"handle":handle,"password":pw},status=303)
        cookie=headers["Set-Cookie"]
        assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie
        return cookie.split(";",1)[0]
    page,_=request("/attendee/signin")
    request("/attendee/signin",{"csrf":nonce(page),"handle":handle,"password":password},origin="https://synthetic.invalid",status=403)
    request("/staff",status=303 if combined else 404)
    # Browser-created test account is immediately usable by the native audience.
    create_page,_=request("/attendee/create")
    other_handle="test-selected-browser"
    request("/attendee/create",{"csrf":nonce(create_page),"handle":other_handle,"password":password,"confirm":password})
    other=native("login",{"handle":other_handle,"password":password})
    native("logout",{},other["access_token"])
    cookie=login(password)
    page,_=request("/attendee",cookie=cookie)
    assert "Synthetic persistent attendee" in page and profile in page
    page,_=request("/attendee/orders/"+order,cookie=cookie)
    assert order in page
    # Browser change revokes the still-active native gateway account proof.
    page,_=request("/attendee/password",cookie=cookie)
    replacement="Synthetic browser rotated credential 93!"
    request("/attendee/password",{"csrf":nonce(page),"current":password,"password":replacement,"confirm":replacement},cookie,status=303)
    native("account",{},native_token,status=403)
    native("login",{"handle":handle,"password":password},status=403)
    a=native("login",{"handle":handle,"password":replacement})
    cookie=login(replacement)
    second="Synthetic native rotated credential 94!"
    native("change-password",{"current_password":replacement,"new_password":second},a["access_token"])
    _,headers=request("/attendee",cookie=cookie,status=303)
    assert headers["Location"]=="/attendee/signin" and "Max-Age=0" in headers["Set-Cookie"]
    fresh=native("login",{"handle":handle,"password":second})
    cookie=login(second)
    page,_=request("/attendee",cookie=cookie)
    request("/attendee/logout",{"csrf":nonce(page)},cookie,status=303)
    print("PASS: selected browser signup, shared profile and receipt, cross-origin denial, two-way password revocation",flush=True)
    return fresh["access_token"]
