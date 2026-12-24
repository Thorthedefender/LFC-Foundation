"""Actual selected Staff browser + native shared owning account, not shared proof."""
from http.client import HTTPSConnection
from urllib.parse import urlencode,urlsplit
from selected_browser_witness import FormParser
from lfc_foundation.security import TlsClientPolicy


def verify_staff_browser(site,handle,password,native_token,*,native,attendee,otp_code,advance):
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
    def nonce(page):
        parser=FormParser();parser.feed(page);assert parser.nonces
        return parser.nonces[0]
    def login(pw,*,status=303):
        page,_=request("/staff/signin")
        _,headers=request("/staff/signin",{"csrf":nonce(page),"handle":handle,"password":pw,"otp":otp_code()},status=status)
        if status!=303:return
        cookie=headers["Set-Cookie"]
        assert all(x in cookie for x in ("Secure","HttpOnly","SameSite=Strict","Path=/staff"))
        return cookie.split(";",1)[0]
    assert "Invited Staff" in request("/")[0]
    request("/staff",status=303)
    request("/staff/hr",status=404)
    page,_=request("/staff/signin")
    request("/staff/signin",{"csrf":nonce(page),"handle":handle,"password":password,"otp":otp_code()},
            origin="https://synthetic.invalid",status=403)
    advance();cookie=login(password)
    page,_=request("/staff",cookie=cookie)
    assert handle in page and "Registration desk" in page
    # A browser cookie is never a native bearer; a native bearer is never a browser cookie.
    native("account",{},cookie.split("=",1)[1],status=403)
    request("/staff",cookie="lfc_staff_account_session="+native_token,status=303)
    request("/attendee",cookie=cookie,status=403)
    advance()
    replacement="Synthetic combined Staff rotated 95!"
    page,_=request("/staff/password",cookie=cookie)
    request("/staff/password",{"csrf":nonce(page),"current":password,"password":replacement,
                             "confirm":replacement,"otp":otp_code()},cookie,status=303)
    native("account",{},native_token,status=403)
    assert attendee()["handle"]==handle
    advance()
    fresh=native("login",{"handle":handle,"password":replacement,"otp":otp_code()})["access_token"]
    advance();cookie=login(replacement)
    advance()
    native("change-password",{"current_password":replacement,"new_password":password,"otp":otp_code()},fresh)
    request("/staff",cookie=cookie,status=303)
    assert attendee()["handle"]==handle
    advance()
    fresh=native("login",{"handle":handle,"password":password,"otp":otp_code()})["access_token"]
    advance();cookie=login(password)
    def role_revoked():
        _,headers=request("/staff",cookie=cookie,status=303)
        assert headers["Location"]=="/staff/signin" and "Max-Age=0" in headers["Set-Cookie"]
    print("PASS: combined selected Staff browser MFA, role, separate proof and two-way password revocation",flush=True)
    return fresh,role_revoked
