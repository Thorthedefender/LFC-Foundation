"""Bounded native TEST attendee credentials at the existing pinned account origin.

The Reg-owned credential and registration listeners stay literal loopback.
Only a new peer-bound gateway bearer is exported; owning proof and session
remain in memory. No cross-realm/issuer promotion or arbitrary proxy.
"""
from dataclasses import dataclass,field
from hashlib import sha256
from http.client import HTTPSConnection,HTTPException
from importlib.resources import files
from time import monotonic
import json,re,secrets,ssl

from lfc_foundation.connector.server import ConnectorHandler
from lfc_foundation.security import TlsClientPolicy
from lfc_foundation.values import decode_canonical,encode_canonical,parse_id

PREFIX="/connection/v1/android-attendee/local-account/"
REG_CONTRACT="b3509f68aae94a8aab9e35b6a2bea8812116c63bc160090b0b2ec1d16d206873"
REGISTRATION_CONTRACT="4c412eea2b23c4b8a97bba8957c255f0e450d020158aae9e79bc806b8ec25ffa"
CLIENT="android-attendee"
TOKEN=re.compile(r"[A-Za-z0-9_-]{43}")
HANDLE=re.compile(r"test-[a-z0-9][a-z0-9._-]{2,31}")
CREDENTIAL_FIELDS={"create":{"handle","password"},"login":{"handle","password"},
                   "account":set(),"logout":set(),"change-password":{"current_password","new_password"}}
REGISTRATION_FIELDS={
    "profile-current":set(),"profile-create":{"attendee_id","display_name"},"history":set(),
    "reserve":{"request_id","tier_id","quantity","discount_code"},"cart-create":{"cart_id"},
    "cart-add":{"cart_id","hold_id"},"cart-remove":{"cart_id","hold_id"},
    "checkout":{"cart_id","order_id"},"test-payment":{"order_id","payment_id"},
    "badge-issue":{"order_id","hold_id","slot"},"order-lines":{"order_id"},"receipt":{"order_id"},
}
UNAUTHENTICATED={"create","login"}


def require(condition):
    if not condition:raise ValueError("Synthetic attendee request denied.")


def digest(raw):
    require(type(raw) is str and TOKEN.fullmatch(raw))
    return sha256(raw.encode("ascii")).hexdigest()


def unique(pairs):
    result={}
    for k,v in pairs:
        require(k not in result);result[k]=v
    return result


def check_contracts():
    for package,name,pin in (("reg_system.identity","local-credentials-v1.json",REG_CONTRACT),
                            ("reg_system.webapi","android-registration-v1.json",REGISTRATION_CONTRACT)):
        data=files(package).joinpath(name).read_bytes()
        require(sha256(data).hexdigest()==pin)


@dataclass(frozen=True)
class Session:
    peer:str
    actor:str
    handle:str
    upstream_token:str=field(repr=False)
    upstream_session:str=field(repr=False)
    expires:int
    deadline:float


class LocalAttendeeGateway:
    def __init__(self,org,event,credential_port,registration_port,tls,clock,badge_key,remaining,*,timer=monotonic):
        require(type(tls) is TlsClientPolicy and tls.ca_file is not None and tls.minimum_version=="1.3"
                and all(type(p) is int and 1<=p<=65535 for p in (credential_port,registration_port))
                and credential_port!=registration_port and callable(clock) and callable(remaining)
                and type(badge_key) is str and re.fullmatch(r"[a-f0-9]{64}",badge_key))
        check_contracts()
        self.org,self.event=parse_id(org),parse_id(event)
        self.credential_port,self.registration_port=credential_port,registration_port
        self.context=tls.context();self.clock,self.remaining,self.timer=clock,remaining,timer
        self.badge_key=badge_key
        self.sessions={}
        self.attempts=[]

    def status(self):
        return {"profile":"synthetic-test","client":CLIENT,"realm":"attendee","account_login":True,
                "scope":{"org":self.org,"event":self.event},"session_persistent":False,"production_authorized":False}

    def _wire(self,port,path,body,token=None):
        raw=encode_canonical(body)
        require(1<=len(raw)<=8192)
        headers={"Content-Type":"application/json","Accept":"application/json","Connection":"close"}
        if token is not None:
            digest(token);headers["Authorization"]="Bearer "+token
        conn=HTTPSConnection("127.0.0.1",port,context=self.context,timeout=4)
        try:
            conn.request("POST",path,body=raw,headers=headers)
            response=conn.getresponse()
            lengths=response.headers.get_all("Content-Length",[])
            require(response.headers.get_all("Content-Type",[])==["application/json"] and len(lengths)==1
                    and re.fullmatch(r"[0-9]{1,6}",lengths[0]) and 0<int(lengths[0])<=262144
                    and not any(response.headers.get(h) is not None for h in ("Location","Set-Cookie","Transfer-Encoding","Content-Encoding")))
            data=response.read(262145);require(len(data)==int(lengths[0]))
            value=json.loads(data.decode("utf-8"),object_pairs_hook=unique,parse_constant=lambda _:require(False))
            require(type(value) is dict)
            return response.status,value
        except (OSError,HTTPException,ValueError,UnicodeError,RecursionError,ssl.SSLError):
            return 503,{"code":"UNAVAILABLE"}
        finally:conn.close()

    def _credential(self,command,body,token=None):
        return self._wire(self.credential_port,"/local-attendee/v1/"+command,
                          body if command=="create" else {**body,"client":CLIENT},token)

    def _registration(self,command,body,token):
        return self._wire(self.registration_port,
            f"/android-attendee/v1/orgs/{self.org}/events/{self.event}/registration/{command}",body,token)

    def _rate(self):
        now=self.timer();self.attempts=[t for t in self.attempts if now-t<60]
        if len(self.attempts)>=20:return False
        self.attempts.append(now);return True

    def _purge(self):
        now=int(self.clock());tick=self.timer()
        self.sessions={key:s for key,s in self.sessions.items() if now<s.expires and tick<s.deadline}

    def _owner_account(self,token):
        code,value=self._credential("account",{},token)
        if code!=200:return code,None
        require(set(value)=={"actor_id","handle","client","expires_at"} and value["client"]==CLIENT
                and type(value["handle"]) is str and HANDLE.fullmatch(value["handle"])
                and type(value["expires_at"]) is int and int(self.clock())<value["expires_at"]<=int(self.clock())+1600)
        parse_id(value["actor_id"])
        return 200,value

    def _public(self,row,token=None):
        now=int(self.clock());remaining=min(row.expires-now,int(row.deadline-self.timer()))
        require(0<remaining<=900)
        value={"actor_id":row.actor,"handle":row.handle,"client":CLIENT,"realm":"attendee",
               "org":self.org,"event":self.event,"fixture_epoch":now,"expires_at_epoch":row.expires,
               "remaining_seconds":remaining,"badge_key":self.badge_key}
        if token is not None:value["access_token"]=token
        return value

    def _login(self,peer,body):
        self._purge()
        if len(self.sessions)>=32:return 429,{"code":"RATE_LIMIT"}
        code,value=self._credential("login",body)
        if code!=200:return self._error(code)
        token=value.get("access_token");ok=False
        try:
            digest(token)
            require(set(value)=={"access_token","client","expires_at_epoch"} and value["client"]==CLIENT
                    and type(value["expires_at_epoch"]) is int)
            code,account=self._owner_account(token)
            require(code==200 and account["expires_at"]==value["expires_at_epoch"]
                    and type(body["handle"]) is str and account["handle"]==body["handle"].lower())
            code,onboard=self._registration("onboard",{},token)
            require(code==200 and onboard=={"state":"verified"})
            code,session=self._registration("session-open",{},token)
            now=int(self.clock());remaining=int(self.remaining())
            require(code==200 and set(session)=={"session","expires_at_epoch"} and type(session["expires_at_epoch"]) is int
                    and now<session["expires_at_epoch"]<=value["expires_at_epoch"] and 0<remaining<=900)
            digest(session["session"])
            expires=min(session["expires_at_epoch"],now+remaining)
            row=Session(peer,account["actor_id"],account["handle"],token,session["session"],expires,self.timer()+expires-now)
            local=secrets.token_urlsafe(32);key=digest(local)
            require(key not in self.sessions and local!=token and local!=session["session"])
            reply=self._public(row,local);self.sessions[key]=row;ok=True
            return 200,reply
        finally:
            if not ok and type(token) is str and TOKEN.fullmatch(token):self._credential("logout",{},token)

    @staticmethod
    def _error(code):
        if code in (400,403,404,409,429):return code,{"code":"DENIED"}
        return 503,{"code":"UNAVAILABLE"}

    def dispatch(self,peer,command,body,local):
        require(type(body) is dict and type(peer) is str)
        self._purge()
        if command in CREDENTIAL_FIELDS:
            require(set(body)==CREDENTIAL_FIELDS[command] and (local is None)==(command in UNAUTHENTICATED))
            if command in ("create","login","change-password") and not self._rate():return 429,{"code":"RATE_LIMIT"}
            if command=="create":
                code,value=self._credential(command,body)
                return (201,value) if code==201 and value=={"state":"created"} else self._error(code)
            if command=="login":return self._login(peer,body)
        elif command.startswith("registration/"):
            route=command.removeprefix("registration/")
            require(route in REGISTRATION_FIELDS and set(body)==REGISTRATION_FIELDS[route] and local is not None)
        else:raise ValueError("Unknown synthetic attendee route.")
        key=digest(local);row=self.sessions.get(key)
        require(row is not None and row.peer==peer)
        code,account=self._owner_account(row.upstream_token)
        if code!=200:
            if code==403:self.sessions.pop(key,None)
            return self._error(code)
        require(account["actor_id"]==row.actor and account["handle"]==row.handle)
        if command=="account":return 200,self._public(row)
        if command in ("logout","change-password"):
            # Remove the gateway proof even if the response was lost. The owning
            # provider controls all-session revocation on password change.
            self.sessions.pop(key,None)
            code,value=self._credential(command,body,row.upstream_token)
            expected={"state":"closed"} if command=="logout" else {"state":"password-changed","login_required":True}
            if code==200 and value==expected:return 200,value
            if command=="change-password":self._credential("logout",{},row.upstream_token)
            return self._error(code)
        code,value=self._registration(route,{**body,"session":row.upstream_session},row.upstream_token)
        if code!=200:return self._error(code)
        # Exact candidate and finite commands own the response shape. Never
        # return a provider bearer/session even on a malformed provider reply.
        require(not ({"access_token","session","password","proof"}&set(value)))
        return 200,value

    def close(self):
        rows=tuple(self.sessions.values());self.sessions.clear()
        deadline=self.timer()+3
        for row in rows:
            if self.timer()>=deadline:break
            try:self._credential("logout",{},row.upstream_token)
            except Exception:pass


class LocalAttendeeHandler(ConnectorHandler):
    """Existing ordinary TLS binding plus a separate exact reviewed route."""
    def _allowed(self):
        return (self._local() and not any(h.lower().startswith(("x-forwarded-","sec-fetch-")) for h in self.headers.keys())
                and self.headers.get("Referer") is None)
    def send_error(self,code,message=None,explain=None):
        if self.path.startswith(PREFIX):return self._reply(code,{"code":"DENIED"})
        return super().send_error(code,message,explain)
    def do_GET(self):
        if not self.path.startswith(PREFIX):return super().do_GET()
        if not self._allowed() or self.headers.get("Authorization") is not None or self.headers.get("Content-Length") is not None:
            return self._reply(403,{"code":"DENIED"})
        if self.path!=PREFIX+"status":return self._reply(404,{"code":"NOT_FOUND"})
        self._reply(200,self.server.local_attendee.status())
    def do_POST(self):
        if not self.path.startswith(PREFIX):return super().do_POST()
        if not self._allowed():return self._reply(403,{"code":"DENIED"})
        command=self.path.removeprefix(PREFIX)
        if command not in CREDENTIAL_FIELDS and not (command.startswith("registration/") and command[13:] in REGISTRATION_FIELDS):
            return self._reply(404,{"code":"NOT_FOUND"})
        try:
            lengths=self.headers.get_all("Content-Length",[])
            require(len(lengths)==1 and re.fullmatch(r"[1-9][0-9]{0,3}",lengths[0])
                    and 1<=int(lengths[0])<=(4096 if command in CREDENTIAL_FIELDS else 8192)
                    and self.headers.get_all("Content-Type")==["application/json"])
            raw=self.rfile.read(int(lengths[0]));require(len(raw)==int(lengths[0]))
            data=decode_canonical(raw)
            tokens=self.headers.get_all("Authorization",[])
            if command in UNAUTHENTICATED:require(not tokens);token=None
            else:
                require(len(tokens)==1 and re.fullmatch(r"Bearer [A-Za-z0-9_-]{43}",tokens[0]));token=tokens[0][7:]
            status,value=self.server.local_attendee.dispatch(self.client_address[0],command,data,token)
        except (ValueError,TypeError,UnicodeError,RecursionError,KeyError,OSError):
            status,value=403,{"code":"DENIED"}
        except Exception:status,value=503,{"code":"UNAVAILABLE"}
        self._reply(status,value)
