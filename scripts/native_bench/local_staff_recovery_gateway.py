"""Optional ordinary native Staff TEST recovery relay, separate from attendees."""
from hashlib import sha256
from importlib.resources import files
from pathlib import Path
import re
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import decode_canonical
from .local_attendee_gateway import require,digest,HANDLE,TOKEN
from .local_staff_gateway import LocalStaffGateway,CLIENTS

STAFF_SHA="6d81f43d742adba5e2be0f1b81be92aefc3da5a3e93061abc143dfb9dbd8f098"
CONTRACT="973af2af24e53a80f518fb2d9186def4fde897fe1670a1acc8f2c9cd8bc472f0"
PREFIXES={c:f"/connection/v1/{c}/local-recovery/" for c in CLIENTS}
UPSTREAM="/local-staff-recovery/v1/"
FIELDS={"issue":{"current_password","otp"},"recover":{"handle","recovery_code","new_password","otp"}}


class NativeStaffRecovery:
    def __init__(self,account,recovery_port,staff_artifact):
        import staff_system
        require(type(account) is LocalStaffGateway and type(recovery_port) is int and 1<=recovery_port<=65535
                and recovery_port not in {account.credential_port,*account.console_ports.values()}
                and isinstance(staff_artifact,Path) and staff_artifact.is_absolute()
                and staff_artifact.name=="lfc-staff-system-0.1.0-dev.38.pyz"
                and sha256(read_artifact(staff_artifact.parent,staff_artifact.name,64*1024*1024)).hexdigest()==STAFF_SHA
                and staff_system.__file__.startswith(str(staff_artifact)+"/")
                and sha256(files("staff_system.identity").joinpath("local-recovery-v1.json").read_bytes()).hexdigest()==CONTRACT)
        self.account,self.recovery_port=account,recovery_port

    def status(self,client):
        require(client in CLIENTS)
        a=self.account
        return {"profile":"synthetic-test","client":client,"realm":"staff","contract_sha256":CONTRACT,
                "scope":{"org":a.org,"event":a.event},"mfa":"totp","mfa_reset":False,"production_authorized":False}

    def dispatch(self,peer,client,command,body,local):
        a=self.account
        require(type(peer) is str and client in CLIENTS and command in FIELDS and type(body) is dict
                and set(body)==FIELDS[command] and (local is None)==(command=="recover"))
        a._purge()
        if not a._rate():return 429,{"code":"RATE_LIMIT"}
        require(type(body["otp"]) is str and re.fullmatch(r"[0-9]{6}",body["otp"]))
        if command=="recover":
            handle=body["handle"]
            require(type(handle) is str and HANDLE.fullmatch(handle.lower())
                    and type(body["recovery_code"]) is str and TOKEN.fullmatch(body["recovery_code"]))
            code,value=a._wire(self.recovery_port,UPSTREAM+command,{**body,"client":client})
            if code==200 and value=={"state":"password-recovered","login_required":True}:
                a.sessions={key:row for key,row in a.sessions.items() if row.handle!=handle.lower()}
                return code,value
            return a._error(code if code!=200 else 503)
        key=digest(local);row=a.sessions.get(key)
        require(row is not None and (row.client,row.peer)==(client,peer))
        code,account=a._account(client,row.upstream)
        if code!=200:
            if code==403:a.sessions.pop(key,None)
            return a._error(code)
        require((account["actor_id"],account["handle"])==(row.actor,row.handle))
        code,_=a._context(client,row.upstream,row.actor)
        if code!=200:
            if code==403:a.sessions.pop(key,None)
            return a._error(code)
        code,value=a._wire(self.recovery_port,UPSTREAM+command,{**body,"client":client},row.upstream)
        if code!=200:return a._error(code)
        now=int(a.clock())
        require(set(value)=={"client","recovery_code","expires_at_epoch"} and value["client"]==client
                and type(value["recovery_code"]) is str and TOKEN.fullmatch(value["recovery_code"])
                and type(value["expires_at_epoch"]) is int and now<value["expires_at_epoch"]<=now+86400)
        return code,value


class NativeStaffRecoveryHandlerMixin:
    def _staff_recovery_route(self):
        return next(((c,self.path.removeprefix(p)) for c,p in PREFIXES.items() if self.path.startswith(p)),None)

    def send_error(self,code,message=None,explain=None):
        if self._staff_recovery_route():return self._reply(code,{"code":"DENIED"})
        return super().send_error(code,message,explain)

    def do_GET(self):
        route=self._staff_recovery_route()
        if not route:return super().do_GET()
        if not self._allowed() or self.headers.get("Authorization") is not None or self.headers.get("Content-Length") is not None:
            return self._reply(403,{"code":"DENIED"})
        client,command=route;extension=getattr(self.server,"native_staff_recovery",None)
        if type(extension) is not NativeStaffRecovery or command!="status":return self._reply(404,{"code":"NOT_FOUND"})
        return self._reply(200,extension.status(client))

    def do_POST(self):
        route=self._staff_recovery_route()
        if not route:return super().do_POST()
        if not self._allowed():return self._reply(403,{"code":"DENIED"})
        client,command=route;extension=getattr(self.server,"native_staff_recovery",None)
        if type(extension) is not NativeStaffRecovery or command not in FIELDS:return self._reply(404,{"code":"NOT_FOUND"})
        try:
            lengths=self.headers.get_all("Content-Length",[])
            require(len(lengths)==1 and re.fullmatch(r"[1-9][0-9]{0,3}",lengths[0])
                    and 1<=int(lengths[0])<=4096 and self.headers.get_all("Content-Type")==["application/json"])
            raw=self.rfile.read(int(lengths[0]));require(len(raw)==int(lengths[0]))
            auth=self.headers.get_all("Authorization",[])
            if command=="recover":require(not auth);token=None
            else:
                require(len(auth)==1 and re.fullmatch(r"Bearer [A-Za-z0-9_-]{43}",auth[0]));token=auth[0][7:]
            code,value=extension.dispatch(self.client_address[0],client,command,decode_canonical(raw),token)
        except (ValueError,TypeError,UnicodeError,RecursionError,KeyError,OSError):code,value=403,{"code":"DENIED"}
        except Exception:code,value=503,{"code":"UNAVAILABLE"}
        return self._reply(code,value)
