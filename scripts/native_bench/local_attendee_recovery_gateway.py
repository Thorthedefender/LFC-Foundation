"""Explicit native TEST recovery extension; never enabled by the existing gateway.

The owning Reg server issues/consumes codes and revokes proofs. This bounded
relay accepts only the ordinary Android attendee lane, not Staff, browser,
paired proofs or an arbitrary upstream path.
"""
from hashlib import sha256
from importlib.resources import files
from pathlib import Path
import re

from lfc_foundation.values import decode_canonical
from .local_attendee_gateway import CLIENT,HANDLE,TOKEN,LocalAttendeeGateway,digest,require

PREFIX="/connection/v1/android-attendee/local-recovery/"
UPSTREAM="/local-attendee-recovery/v1/"
REG_PINS={
    "lfc-reg-system-0.1.0-dev.32.pyz":"6f451cda7ddc2c3dfdecc7940c1bb9b2b944cf0185ff15d214656fef744c9ab0",
    "lfc-reg-system-0.1.0-dev.33.pyz":"6f5046944b8f0b03282319618c74092c641c57fd52c471688fd85f05eb46d862",
}
CONTRACT="b0c8e2685ca7263fb6ead6425b63d7decb73bf3c179ea60d0fb9754f1e0d9dbb"
FIELDS={"issue":{"current_password"},"recover":{"handle","recovery_code","new_password"}}


class NativeAttendeeRecovery:
    def __init__(self,account,reg_artifact):
        import reg_system
        from lfc_foundation.release.artifacts import read_artifact
        require(type(account) is LocalAttendeeGateway and isinstance(reg_artifact,Path))
        # Exact reviewed imported package; no source checkout or alternate
        # registration version may silently gain recovery authority.
        require(reg_artifact.is_absolute() and reg_artifact.name in REG_PINS
                and sha256(read_artifact(reg_artifact.parent,reg_artifact.name,64*1024*1024)).hexdigest()==REG_PINS[reg_artifact.name]
                and reg_system.__file__.startswith(str(reg_artifact)+"/")
                and sha256(files("reg_system.identity").joinpath("local-recovery-v1.json").read_bytes()).hexdigest()==CONTRACT)
        self.account=account

    def status(self):
        a=self.account
        return {"profile":"synthetic-test","client":CLIENT,"realm":"attendee","contract_sha256":CONTRACT,
                "scope":{"org":a.org,"event":a.event},"production_authorized":False}

    def dispatch(self,peer,command,body,local):
        a=self.account
        require(type(peer) is str and command in FIELDS and type(body) is dict and set(body)==FIELDS[command]
                and (local is None)==(command=="recover"))
        a._purge()
        if not a._rate():return 429,{"code":"RATE_LIMIT"}
        if command=="recover":
            handle=body["handle"]
            require(type(handle) is str and HANDLE.fullmatch(handle.lower())
                    and type(body["recovery_code"]) is str and TOKEN.fullmatch(body["recovery_code"]))
            code,value=a._wire(a.credential_port,UPSTREAM+command,{**body,"client":CLIENT})
            if code==200 and value=={"state":"password-recovered","login_required":True}:
                a.sessions={key:row for key,row in a.sessions.items() if row.handle!=handle.lower()}
                return 200,value
            return a._error(code if code!=200 else 503)
        key=digest(local);row=a.sessions.get(key)
        require(row is not None and row.peer==peer)
        code,account=a._owner_account(row.upstream_token)
        if code!=200:
            if code==403:a.sessions.pop(key,None)
            return a._error(code)
        require(account["actor_id"]==row.actor and account["handle"]==row.handle)
        code,value=a._wire(a.credential_port,UPSTREAM+command,{**body,"client":CLIENT},row.upstream_token)
        if code!=200:return a._error(code)
        now=int(a.clock())
        require(set(value)=={"client","recovery_code","expires_at_epoch"} and value["client"]==CLIENT
                and type(value["recovery_code"]) is str and TOKEN.fullmatch(value["recovery_code"])
                and type(value["expires_at_epoch"]) is int and now<value["expires_at_epoch"]<=now+604800)
        return 200,value


class NativeRecoveryHandlerMixin:
    """Only a host that explicitly mounts an exact reviewed extension can serve it."""
    def send_error(self,code,message=None,explain=None):
        if self.path.startswith(PREFIX):return self._reply(code,{"code":"DENIED"})
        return super().send_error(code,message,explain)

    def do_GET(self):
        if not self.path.startswith(PREFIX):return super().do_GET()
        if not self._allowed() or self.headers.get("Authorization") is not None or self.headers.get("Content-Length") is not None:
            return self._reply(403,{"code":"DENIED"})
        extension=getattr(self.server,"native_attendee_recovery",None)
        if type(extension) is not NativeAttendeeRecovery or self.path!=PREFIX+"status":
            return self._reply(404,{"code":"NOT_FOUND"})
        return self._reply(200,extension.status())

    def do_POST(self):
        if not self.path.startswith(PREFIX):return super().do_POST()
        if not self._allowed():return self._reply(403,{"code":"DENIED"})
        command=self.path.removeprefix(PREFIX)
        extension=getattr(self.server,"native_attendee_recovery",None)
        if type(extension) is not NativeAttendeeRecovery or command not in FIELDS:
            return self._reply(404,{"code":"NOT_FOUND"})
        try:
            lengths=self.headers.get_all("Content-Length",[])
            require(len(lengths)==1 and re.fullmatch(r"[1-9][0-9]{0,3}",lengths[0])
                    and 1<=int(lengths[0])<=4096 and self.headers.get_all("Content-Type")==["application/json"])
            raw=self.rfile.read(int(lengths[0]));require(len(raw)==int(lengths[0]))
            body=decode_canonical(raw)
            auth=self.headers.get_all("Authorization",[])
            if command=="recover":require(not auth);token=None
            else:
                require(len(auth)==1 and re.fullmatch(r"Bearer [A-Za-z0-9_-]{43}",auth[0]));token=auth[0][7:]
            status,value=extension.dispatch(self.client_address[0],command,body,token)
        except (ValueError,TypeError,UnicodeError,RecursionError,KeyError,OSError):
            status,value=403,{"code":"DENIED"}
        except Exception:status,value=503,{"code":"UNAVAILABLE"}
        return self._reply(status,value)
