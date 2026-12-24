"""Actual private native staff TLS, owning credentials, MFA and scoped shifts."""
from hashlib import sha256
from http.client import HTTPSConnection
from urllib.parse import urlsplit
from dataclasses import replace
from secrets import token_bytes
import json


def verify_local_staff(state,root):
    from lfc_foundation.security import SecretValue,TlsClientPolicy
    from lfc_foundation.values import encode_canonical,new_id
    from lfc_foundation.data import LocalStore,StoreConfig
    from staff_system.identity.local_mfa import otp
    from .local_staff_gateway import PREFIXES
    gateway=state["gateway"];assert gateway.local_staff_available()
    training=state["staff_training"];clock=training.clock;assert clock.test
    endpoint=urlsplit(gateway.origin);ctx=TlsClientPolicy(ca_file=gateway.certificate.with_suffix(".pem")).context()
    w,d="windows-staff","android-staff"
    def call(client,route,body=None,token=None,extra=None,raw=False):
        headers=dict(extra or {});data=encode_canonical(body) if body is not None else None
        if data is not None:headers["Content-Type"]="application/json"
        if token is not None:headers["Authorization"]="Bearer "+token
        conn=HTTPSConnection(endpoint.hostname,endpoint.port,context=ctx,timeout=8)
        try:
            conn.request("POST" if data is not None else "GET",route if raw else PREFIXES[client]+route,data,headers)
            response=conn.getresponse();return response.status,json.loads(response.read())
        finally:conn.close()
    def ok(client,route,body=None,token=None):
        status,value=call(client,route,body,token)
        assert status==200,(client,route,status,value)
        return value
    for client in (w,d):
        value=ok(client,"status")
        assert value=={"profile":"synthetic-test","client":client,"realm":"staff","account_login":True,
                       "invitation_only":True,"mfa":"totp","scope":{"org":state["org"],"event":state["event"]},
                       "session_persistent":False,"production_authorized":False}
        assert call(client,"status",extra={"Origin":"https://synthetic.invalid"})[0]==403
        assert call(client,"account",{})[0]==403
        assert call(client,"enroll",{})[0]==404
        assert call(client,"console/hr-role-request",{})[0]==404
        assert call(client,"console/desk",{})[0]==404
    password="Synthetic-only training passphrase";changed="Synthetic-only changed passphrase"
    seed=token_bytes(32);other_seed=token_bytes(32)
    code=lambda s:otp(s,clock()//30)
    actor=training.enroll("test-native-volunteer",SecretValue(password.encode()),SecretValue(seed),SecretValue(code(seed).encode()),"volunteer")
    other=training.enroll("test-native-desk",SecretValue(password.encode()),SecretValue(other_seed),SecretValue(code(other_seed).encode()),"registration-desk")
    assert actor!=other
    def login(client,handle="test-native-volunteer",pw=password,s=seed):
        value=ok(client,"login",{"handle":handle,"password":pw,"otp":code(s)})
        assert set(value)=={"access_token","actor_id","handle","client","realm","org","event","role","staff_mfa",
                            "scope_hints","expires_at_epoch","remaining_seconds"}
        assert value["client"]==client and value["realm"]=="staff" and value["staff_mfa"] is True
        assert 0<value["remaining_seconds"]<=900
        return value
    assert call(w,"login",{"handle":"test-native-volunteer","password":password,"otp":code(seed)})[0]==403
    clock.advance()
    a=login(w);at=a["access_token"];assert a["actor_id"]==actor and a["role"]=="volunteer"
    assert call(d,"login",{"handle":"test-native-volunteer","password":password,"otp":code(seed)})[0]==403
    clock.advance()
    b=login(d);bt=b["access_token"];assert b["actor_id"]==actor and at!=bt
    c=login(w,"test-native-desk",s=other_seed);ct=c["access_token"];assert c["actor_id"]==other and c["role"]=="registration-desk"
    assert call(w,"account",{},bt)[0]==403 and call(d,"account",{},at)[0]==403
    assert ok(w,"account",{},at)["actor_id"]==actor
    assert call(w,"account",{},at,extra={"X-Forwarded-For":"127.0.0.1"})[0]==403
    assert call(w,"account",{},at,extra={"X-LFC-Reg-Proof":"A"*43})[0]==403
    assert call(w,"console/shifts",{"org":new_id()},at)[0]==403
    assert ok(w,"console/session-info",{},at)["role"]=="volunteer"
    shifts=ok(d,"console/shifts",{},bt)["items"];assert shifts
    request=ok(d,"console/shift-apply",{"shift":shifts[0]["id"]},bt);assert request["state"]=="pending"
    assert ok(w,"console/shift-apply",{"shift":shifts[0]["id"]},at)==request
    assert call(w,"console/shifts",{},ct)[0]==403
    adapter=gateway._server.local_staff
    row=adapter.sessions[sha256(at.encode()).hexdigest()];assert row.upstream not in (at,bt,ct)
    assert call(w,"account",{},row.upstream)[0]==403
    assert call(w,"/connection/v1/windows-staff/profile",token=at,raw=True)[0]==403
    assert call(w,"/connection/v1/android-attendee/local-account/account",{},at,raw=True)[0]==403
    pair=gateway.code(w,manual=True)
    status,paired=call(w,"/connection/v1/windows-staff/exchange",{"code":pair},raw=True);assert status==200
    assert call(w,"account",{},paired["access_token"])[0]==403
    call(w,"/connection/v1/windows-staff/logout",{},paired["access_token"],raw=True)
    try:adapter.dispatch("192.168.99.99",w,"account",{},at)
    except ValueError:pass
    else:raise AssertionError("Staff proof crossed observed peer")
    with LocalStore(StoreConfig(root/"staff","LFC-Staff-System","test")) as store:
        for token in (at,bt,ct):
            assert store.connection.execute("SELECT count(*) FROM staff_local_access WHERE digest=?",(sha256(token.encode()).hexdigest(),)).fetchone()==(0,)
    clock.advance()
    assert ok(w,"change-password",{"current_password":password,"new_password":changed,"otp":code(seed)},at)=={
        "state":"password-changed","login_required":True}
    assert call(w,"account",{},at)[0]==403 and call(d,"console/session-info",{},bt)[0]==403
    assert ok(w,"account",{},ct)["actor_id"]==other
    clock.advance()
    assert call(w,"login",{"handle":"test-native-volunteer","password":password,"otp":code(seed)})[0]==403
    fresh=login(w,pw=changed);ft=fresh["access_token"]
    assert fresh["actor_id"]==actor and ok(w,"console/shift-apply",{"shift":shifts[0]["id"]},ft)==request
    assert ok(w,"logout",{},ft)=={"state":"closed"}
    assert call(w,"account",{},ft)[0]==403
    # A role change and offboard are performed only at the owning Staff store,
    # using two independent synthetic reviewer proofs. The native gateway must
    # not continue to accept the old client bearer after either transition.
    clock.advance()
    x=login(d,pw=changed);xt=x["access_token"]
    from lfc_foundation.config import Config
    from lfc_foundation.identity import SyntheticAuthority
    from staff_system.identity import StaffAuthority,seed_test_operator
    from staff_system.identity.directory import ADMIN_ACTIONS
    from staff_system.identity.local_credentials import LocalStaffCredentials
    from staff_system.operations.roles import RoleChanges
    clock.advance()
    with LocalStore(StoreConfig(root/"staff","LFC-Staff-System","test")) as store:
        local=LocalStaffCredentials(store,training.key,clock=clock)
        trust=local.trust(w);synthetic=SyntheticAuthority(Config(profile="test"),trust,clock=clock)
        auth=StaffAuthority(store,trust,synthetic,clock=clock)
        tokens=[]
        for _ in range(2):
            subject=new_id();seed_test_operator(store,trust,training.scope,subject,new_id(),clock()+1600)
            tokens.append(synthetic.issue(subject," ".join(ADMIN_ACTIONS)).access)
        a,b=tokens;roles=RoleChanges(auth)
        member=store.connection.execute("SELECT id FROM staff_memberships WHERE actor_id=?",(actor,)).fetchone()[0]
        preview=roles.preview(a,training.scope,member,"registration-desk")
        req=roles.request(a,training.scope,member,"registration-desk",preview["review"])["request_id"]
        review=roles.review(b,training.scope,req)
        assert roles.approve(b,training.scope,req,review["review"])=="approved"
        review=roles.review(a,training.scope,req)
        assert roles.commit(a,training.scope,req,review["review"])=="updated"
    assert call(d,"account",{},xt)[0]==403
    clock.advance()
    x=login(d,pw=changed);xt=x["access_token"]
    assert x["role"]=="registration-desk" and call(d,"console/shifts",{},xt)[0]==403
    with LocalStore(StoreConfig(root/"staff","LFC-Staff-System","test")) as store:
        auth=StaffAuthority(store,trust,synthetic,clock=clock)
        assert auth.offboard(a,training.scope,member)=="offboarded"
    assert call(d,"account",{},xt)[0]==403
    key=sha256(ct.encode()).hexdigest();adapter.sessions[key]=replace(adapter.sessions[key],deadline=adapter.timer()-1)
    assert call(w,"account",{},ct)[0]==403 and key not in adapter.sessions
    assert not (root/"proofs").exists()
    print("Actual reviewed native Staff TLS: invited local accounts, distinct audiences and MFA replay denial, own shifts, cross-peer/realm/proof denial, reviewed role epoch/offboard, password rotation revokes both clients, relogin/logout.")
