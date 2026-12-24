"""Actual reviewed local credential and registration lanes through one TLS origin."""
from http.client import HTTPSConnection
from urllib.parse import urlsplit
from hashlib import sha256
import json


def verify_local_attendee(state,root):
    from lfc_foundation.values import encode_canonical,new_id
    from lfc_foundation.security import TlsClientPolicy
    from lfc_foundation.data import LocalStore,StoreConfig
    from .local_attendee_gateway import PREFIX
    gateway=state["gateway"];assert gateway.local_attendee_available()
    endpoint=urlsplit(gateway.origin);context=TlsClientPolicy(ca_file=gateway.certificate.with_suffix(".pem")).context()
    def call(verb,route,body=None,token=None,extra=None,raw_path=False):
        headers=dict(extra or {});raw=encode_canonical(body) if body is not None else None
        if raw is not None:headers["Content-Type"]="application/json"
        if token is not None:headers["Authorization"]="Bearer "+token
        conn=HTTPSConnection(endpoint.hostname,endpoint.port,context=context,timeout=8)
        try:
            conn.request(verb,route if raw_path else PREFIX+route,body=raw,headers=headers)
            res=conn.getresponse();return res.status,json.loads(res.read())
        finally:conn.close()
    def ok(route,body,token=None,status=200):
        code,data=call("POST",route,body,token)
        assert code==status,(route,code)
        return data
    org,event=state["org"],state["event"]
    assert call("GET","status")[1]=={"profile":"synthetic-test","client":"android-attendee","realm":"attendee",
        "account_login":True,"scope":{"org":org,"event":event},"session_persistent":False,"production_authorized":False}
    assert call("GET","status",extra={"Origin":"https://synthetic.invalid"})[0]==403
    assert call("POST","account",{})[0]==403
    assert call("POST","create",{"handle":"test-native-a","password":"synthetic passphrase Alpha","role":"admin"})[0]==403
    assert call("POST","login",{"handle":"test-native-a","password":"synthetic passphrase Alpha","client":"website-attendee"})[0]==403
    assert call("POST","registration/session-open",{})[0]==404
    password="synthetic passphrase Alpha";new_password="synthetic passphrase Beta"
    for handle in ("test-native-a","test-native-b"):
        assert ok("create",{"handle":handle,"password":password},status=201)=={"state":"created"}
    def login(handle,pw=password):
        data=ok("login",{"handle":handle,"password":pw})
        assert data["client"]=="android-attendee" and data["realm"]=="attendee"
        assert data["org"]==org and data["event"]==event and data["badge_key"]==state["badge_public_key"]
        assert 0<data["remaining_seconds"]<=900 and 0<data["expires_at_epoch"]-data["fixture_epoch"]<=900
        assert set(data)=={"access_token","actor_id","handle","client","realm","org","event","fixture_epoch",
                           "expires_at_epoch","remaining_seconds","badge_key"}
        return data
    a=login("test-native-a");other=login("test-native-a");b=login("test-native-b")
    at,bt,ot=a["access_token"],b["access_token"],other["access_token"]
    assert len({at,bt,ot})==3 and a["actor_id"]==other["actor_id"]!=b["actor_id"]
    assert ok("account",{},at)["handle"]=="test-native-a"
    owned=gateway._server.local_attendee.sessions[sha256(at.encode("ascii")).hexdigest()]
    assert owned.upstream_token not in (at,bt,ot) and owned.upstream_session not in (at,bt,ot)
    assert call("POST","account",{},owned.upstream_token)[0]==403
    assert call("POST","account?client=android-attendee",{},at)[0]==404
    assert call("POST","account",{},at,extra={"X-Forwarded-Proto":"https"})[0]==403
    assert call("POST","account",{},at,extra={"Sec-Fetch-Site":"same-origin"})[0]==403
    # The ordinary pairing and credential proof realms cannot substitute.
    assert call("GET","/connection/v1/android-attendee/profile",token=at,raw_path=True)[0]==403
    assert call("GET","/connection/v1/windows-staff/profile",token=at,raw_path=True)[0]==403
    code=gateway.code("android-attendee",manual=True)
    code,paired=call("POST","/connection/v1/android-attendee/exchange",{"code":code},raw_path=True)
    assert code==200 and call("POST","account",{},paired["access_token"])[0]==403
    call("POST","/connection/v1/android-attendee/logout",{},paired["access_token"],raw_path=True)
    # Owning credentials and provider session never cross the gateway.
    with LocalStore(StoreConfig(root/"reg","LFC-Reg-System","test")) as store:
        for token in (at,bt,ot):
            digest=sha256(token.encode("ascii")).hexdigest()
            assert store.connection.execute("SELECT count(*) FROM attendee_local_access WHERE digest=?",(digest,)).fetchone()==(0,)
            assert store.connection.execute("SELECT count(*) FROM attendee_sessions WHERE digest=?",(digest,)).fetchone()==(0,)
    # Current own profile, paid synthetic order, receipt and badge; another
    # native local account cannot read this order or use a caller session.
    profile,hold,cart,order,payment=[new_id() for _ in range(5)]
    def reg(command,token=at,**fields):return ok("registration/"+command,fields,token)
    assert reg("profile-create",attendee_id=profile,display_name="Synthetic native account")=={"state":"created"}
    assert reg("profile-current")["profile"]["attendee_id"]==profile
    assert reg("profile-current",bt)["profile"] is None
    assert call("POST","registration/profile-current",{"session":"x"*43},at)[0]==403
    assert reg("history",bt)["orders"]==[]
    catalog=call("GET",f"/connection/v1/public/provider/android-attendee/public/v1/orgs/{org}/events/{event}/catalog",raw_path=True)[1]
    tier=catalog["tiers"][0]["tier_id"]
    assert reg("reserve",request_id=hold,tier_id=tier,quantity=1,discount_code=None)["status"]=="held"
    assert reg("cart-create",cart_id=cart)=={"state":"created"}
    assert reg("cart-add",cart_id=cart,hold_id=hold)=={"state":"added"}
    assert reg("checkout",cart_id=cart,order_id=order)["state"]=="pending"
    assert reg("test-payment",order_id=order,payment_id=payment)["state"]=="captured"
    assert reg("receipt",order_id=order)["receipt_available"] is True
    assert reg("badge-issue",order_id=order,hold_id=hold,slot=1)["credential"]
    assert call("POST","registration/receipt",{"order_id":order},bt)[0] in (403,404)
    assert call("POST","registration/receipt",{"order_id":order,"org":new_id()},at)[0]==403
    # Wrong observed peer fails, even if a valid gateway token is supplied.
    try:gateway._server.local_attendee.dispatch("192.168.99.99","account",{},at)
    except ValueError:pass
    else:raise AssertionError("Cross-peer gateway proof accepted")
    assert ok("change-password",{"current_password":password,"new_password":new_password},at)=={"state":"password-changed","login_required":True}
    assert call("POST","account",{},at)[0]==403 and call("POST","registration/history",{},ot)[0]==403
    assert call("POST","login",{"handle":"test-native-a","password":password})[0]==403
    fresh=login("test-native-a",new_password)
    assert fresh["actor_id"]==a["actor_id"]
    assert reg("receipt",fresh["access_token"],order_id=order)["receipt_available"] is True
    assert ok("logout",{},fresh["access_token"])=={"state":"closed"}
    assert call("POST","account",{},fresh["access_token"])[0]==403
    assert ok("account",{},bt)["actor_id"]==b["actor_id"]
    assert ok("logout",{},bt)=={"state":"closed"}
    from dataclasses import replace
    expiring=login("test-native-b");xt=expiring["access_token"];key=sha256(xt.encode("ascii")).hexdigest()
    adapter=gateway._server.local_attendee
    adapter.sessions[key]=replace(adapter.sessions[key],deadline=adapter.timer()-1)
    assert call("POST","account",{},xt)[0]==403 and key not in adapter.sessions
    assert not (root/"proofs").exists()
    print("Actual reviewed native attendee account TLS: create/login/account, exact owning profile/order/receipt/badge, peer/realm/cross-account denial, password change revokes both login sessions, relogin and logout; no provider proof export.")
