"""Staff-owned native TEST accounts: separate audiences, fixed owning scope.

No enrollment, HR administration, Registration proof or generic proxy on LAN.
"""
from dataclasses import dataclass,field
from hashlib import sha256
from importlib.resources import files
from time import monotonic
from http.client import HTTPSConnection,HTTPException
import json,re,secrets

from lfc_foundation.security import TlsClientPolicy
from lfc_foundation.values import encode_canonical,decode_canonical,parse_id
from .local_attendee_gateway import LocalAttendeeHandler,require,digest,unique,HANDLE,TOKEN

CLIENTS=("windows-staff","android-staff")
ROLES=("volunteer","registration-desk","badge-operator")
FIELDS={"login":{"handle","password","otp"},"account":set(),"logout":set(),
        "change-password":{"current_password","new_password","otp"},
        "console/session-info":set(),"console/shifts":set(),"console/shift-apply":{"shift"}}
PREFIXES={c:f"/connection/v1/{c}/local-account/" for c in CLIENTS}
PINS=(("staff_system.identity","local-credentials-v1.json","22b9d0c1611a070c1aaaaaeddf06959dce7b155355ac72caeea8f46287a6b2ad"),
      ("staff_system.console","console-v1.json","b14bda1747cd94b35dbf8177593a7c683e31afab904c16c4aed5e143d638e22f"),
      ("staff_system.console","android-console-v1.json","6e82ef47883b36156c3896a7909a6ebb0653be2b13eb09bc5ae0a4cd90841327"))


def check_contracts():
    for package,name,pin in PINS:
        require(sha256(files(package).joinpath(name).read_bytes()).hexdigest()==pin)


@dataclass(frozen=True)
class StaffSession:
    client:str
    peer:str
    actor:str
    handle:str
    upstream:str=field(repr=False)
    expires:int
    deadline:float


class LocalStaffGateway:
    def __init__(self,org,event,credential_port,console_ports,tls,clock,remaining,timer=monotonic):
        check_contracts()
        require(type(tls) is TlsClientPolicy and tls.ca_file is not None and tls.minimum_version=="1.3"
                and set(console_ports)==set(CLIENTS) and len({credential_port,*console_ports.values()})==3
                and all(type(p) is int and 1<=p<=65535 for p in (credential_port,*console_ports.values())))
        self.org,self.event=parse_id(org),parse_id(event)
        self.credential_port,self.console_ports=credential_port,dict(console_ports)
        self.context=tls.context();self.clock,self.remaining,self.timer=clock,remaining,timer
        self.sessions={};self.attempts=[]

    def status(self,client):
        require(client in CLIENTS)
        return {"profile":"synthetic-test","client":client,"realm":"staff","account_login":True,
                "invitation_only":True,"mfa":"totp","scope":{"org":self.org,"event":self.event},
                "session_persistent":False,"production_authorized":False}

    def _wire(self,port,path,body,token=None):
        raw=encode_canonical(body);require(1<=len(raw)<=4096)
        headers={"Content-Type":"application/json","Accept":"application/json","Connection":"close"}
        if token is not None:digest(token);headers["Authorization"]="Bearer "+token
        conn=HTTPSConnection("127.0.0.1",port,context=self.context,timeout=4)
        try:
            conn.request("POST",path,body=raw,headers=headers)
            res=conn.getresponse();lengths=res.headers.get_all("Content-Length",[])
            require(res.headers.get_all("Content-Type")==["application/json"] and len(lengths)==1
                and re.fullmatch(r"[0-9]{1,6}",lengths[0]) and 0<int(lengths[0])<=262144
                and not any(res.headers.get(h) is not None for h in ("Location","Set-Cookie","Transfer-Encoding","Content-Encoding")))
            raw=res.read(262145);require(len(raw)==int(lengths[0]))
            value=json.loads(raw.decode("utf-8"),object_pairs_hook=unique,parse_constant=lambda _:require(False))
            require(type(value) is dict)
            return res.status,value
        except (OSError,HTTPException,ValueError,UnicodeError,RecursionError):return 503,{"code":"UNAVAILABLE"}
        finally:conn.close()

    def _credential(self,client,command,body,token=None):
        return self._wire(self.credential_port,"/local-staff/v1/"+command,{**body,"client":client},token)

    def _console(self,client,command,body,token):
        lane="staff" if client=="windows-staff" else "android-staff"
        return self._wire(self.console_ports[client],f"/{lane}/v1/orgs/{self.org}/events/{self.event}/console/{command}",body,token)

    @staticmethod
    def _error(code):
        return (code,{"code":"DENIED"}) if code in (400,403,404,409,429) else (503,{"code":"UNAVAILABLE"})

    def _purge(self):
        now,tick=int(self.clock()),self.timer()
        self.sessions={k:s for k,s in self.sessions.items() if now<s.expires and tick<s.deadline}

    def _rate(self):
        tick=self.timer();self.attempts=[t for t in self.attempts if tick-t<60]
        if len(self.attempts)>=20:return False
        self.attempts.append(tick);return True

    def _account(self,client,token):
        code,value=self._credential(client,"account",{},token)
        if code!=200:return code,None
        require(set(value)=={"actor_id","handle","client","expires_at"} and value["client"]==client
                and type(value["handle"]) is str and HANDLE.fullmatch(value["handle"])
                and type(value["expires_at"]) is int and int(self.clock())<value["expires_at"]<=int(self.clock())+1600)
        parse_id(value["actor_id"])
        return 200,value

    def _context(self,client,token,actor):
        code,value=self._console(client,"session-info",{},token)
        if code!=200:return code,None
        require(set(value)=={"actor_id","org_id","event_id","event_label","event_state","role","scope_hints",
                             "issued_at_epoch","expires_at_epoch","staff_mfa"}
                and (value["actor_id"],value["org_id"],value["event_id"])==(actor,self.org,self.event)
                and value["role"] in ROLES and value["staff_mfa"] is True
                and type(value["scope_hints"]) is list and all(type(s) is str for s in value["scope_hints"])
                and type(value["expires_at_epoch"]) is int and int(self.clock())<value["expires_at_epoch"]<=int(self.clock())+1600)
        return 200,value

    def _public(self,row,context,token=None):
        now=int(self.clock());remaining=min(row.expires-now,int(row.deadline-self.timer()))
        require(0<remaining<=900)
        result={"actor_id":row.actor,"handle":row.handle,"client":row.client,"realm":"staff",
                "org":self.org,"event":self.event,"role":context["role"],"staff_mfa":True,
                "scope_hints":context["scope_hints"],"expires_at_epoch":row.expires,"remaining_seconds":remaining}
        if token is not None:result["access_token"]=token
        return result

    def _login(self,peer,client,body):
        if len(self.sessions)>=32:return 429,{"code":"RATE_LIMIT"}
        code,value=self._credential(client,"login",body)
        if code!=200:return self._error(code)
        token=value.get("access_token");ok=False
        try:
            digest(token)
            require(set(value)=={"access_token","client","expires_at_epoch"} and value["client"]==client
                and type(value["expires_at_epoch"]) is int)
            code,a=self._account(client,token)
            require(code==200 and a["expires_at"]==value["expires_at_epoch"]
                and type(body["handle"]) is str and a["handle"]==body["handle"].lower())
            code,context=self._context(client,token,a["actor_id"]);require(code==200)
            now=int(self.clock());remaining=int(self.remaining())
            require(0<remaining<=900)
            expires=min(a["expires_at"],context["expires_at_epoch"],now+remaining);require(expires>now)
            local=secrets.token_urlsafe(32);key=digest(local)
            require(local!=token and key not in self.sessions)
            row=StaffSession(client,peer,a["actor_id"],a["handle"],token,expires,self.timer()+expires-now)
            result=self._public(row,context,local);self.sessions[key]=row;ok=True
            return 200,result
        finally:
            if not ok and type(token) is str and TOKEN.fullmatch(token):self._credential(client,"logout",{},token)

    def dispatch(self,peer,client,command,body,local):
        require(client in CLIENTS and command in FIELDS and type(body) is dict and set(body)==FIELDS[command]
                and (local is None)==(command=="login"))
        self._purge()
        if command in ("login","change-password") and not self._rate():return 429,{"code":"RATE_LIMIT"}
        if command=="login":return self._login(peer,client,body)
        key=digest(local);row=self.sessions.get(key)
        require(row is not None and (row.client,row.peer)==(client,peer))
        code,a=self._account(client,row.upstream)
        if code!=200:
            if code==403:self.sessions.pop(key,None)
            return self._error(code)
        require((a["actor_id"],a["handle"])==(row.actor,row.handle))
        code,context=self._context(client,row.upstream,row.actor)
        if code!=200:
            if code==403:self.sessions.pop(key,None)
            return self._error(code)
        if command=="account":return 200,self._public(row,context)
        if command in ("logout","change-password"):
            self.sessions.pop(key,None)
            code,value=self._credential(client,command,body,row.upstream)
            expected={"state":"closed"} if command=="logout" else {"state":"password-changed","login_required":True}
            if code==200 and value==expected:return code,value
            if command=="change-password":self._credential(client,"logout",{},row.upstream)
            return self._error(code)
        if command=="console/session-info":return 200,context
        if "staff.shift.read" not in context["scope_hints"]:return 403,{"code":"DENIED"}
        code,value=self._console(client,command.removeprefix("console/"),body,row.upstream)
        if code!=200:return self._error(code)
        require(not ({"access_token","session","password","proof","invitation"}&set(value)))
        return 200,value

    def close(self):
        rows=tuple(self.sessions.values());self.sessions.clear();deadline=self.timer()+3
        for row in rows:
            if self.timer()>=deadline:break
            try:self._credential(row.client,"logout",{},row.upstream)
            except Exception:pass


class LocalStaffHandler(LocalAttendeeHandler):
    def _staff_route(self):
        return next(((client,self.path.removeprefix(prefix)) for client,prefix in PREFIXES.items() if self.path.startswith(prefix)),None)

    def send_error(self,code,message=None,explain=None):
        if self._staff_route():return self._reply(code,{"code":"DENIED"})
        return super().send_error(code,message,explain)

    def do_GET(self):
        route=self._staff_route()
        if not route:return super().do_GET()
        client,command=route
        if not self._allowed() or self.headers.get("Authorization") is not None or self.headers.get("Content-Length") is not None:
            return self._reply(403,{"code":"DENIED"})
        if command!="status":return self._reply(404,{"code":"NOT_FOUND"})
        self._reply(200,self.server.local_staff.status(client))

    def do_POST(self):
        route=self._staff_route()
        if not route:return super().do_POST()
        client,command=route
        if not self._allowed():return self._reply(403,{"code":"DENIED"})
        if command not in FIELDS:return self._reply(404,{"code":"NOT_FOUND"})
        try:
            lengths=self.headers.get_all("Content-Length",[])
            require(len(lengths)==1 and re.fullmatch(r"[1-9][0-9]{0,3}",lengths[0])
                and int(lengths[0])<=4096 and self.headers.get_all("Content-Type")==["application/json"])
            raw=self.rfile.read(int(lengths[0]));require(len(raw)==int(lengths[0]))
            tokens=self.headers.get_all("Authorization",[])
            if command=="login":require(not tokens);token=None
            else:require(len(tokens)==1 and re.fullmatch(r"Bearer [A-Za-z0-9_-]{43}",tokens[0]));token=tokens[0][7:]
            code,value=self.server.local_staff.dispatch(self.client_address[0],client,command,decode_canonical(raw),token)
        except (ValueError,TypeError,UnicodeError,RecursionError,KeyError,OSError):code,value=403,{"code":"DENIED"}
        except Exception:code,value=503,{"code":"UNAVAILABLE"}
        self._reply(code,value)
