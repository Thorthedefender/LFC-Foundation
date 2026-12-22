"""RFC 9457-style safe problem mapping from known LFC failures."""
from dataclasses import dataclass
from ..values import new_id,parse_id,ValueContractError
from ..contracts import ContractError
from ..framework import FrameworkError
from ..communication import CommunicationError
from ..identity import IdentityError
from ..security import SecurityError
from .catalog import CATALOG,ERROR_MAP


@dataclass(frozen=True)
class Problem:
    code:str
    status:int
    title:str
    correlation_id:str
    retry_hint:bool

    def __post_init__(self):
        if type(self.code) is not str or self.code not in CATALOG or (self.status,self.title,self.retry_hint)!=CATALOG[self.code]:
            raise ValueError("Invalid public problem definition.")
        parse_id(self.correlation_id)

    def as_dict(self):
        return {"type":"urn:lfc:problem:"+self.code.lower().replace("_","-"),
                "title":self.title,"status":self.status,"code":self.code,
                "correlation_id":self.correlation_id,"retry_hint":self.retry_hint}


def safe_correlation(candidate):
    try:return parse_id(candidate)
    except ValueContractError:return new_id()


def problem_for(error,*,correlation_id=None,hide_denied=False):
    # Never read/serialize arbitrary exception message, args, stack or request.
    known=type(error) in (ValueContractError,ContractError,FrameworkError,CommunicationError,IdentityError,SecurityError)
    code=error.code if known and type(error.code) is str else "INTERNAL_ERROR"
    code=ERROR_MAP.get(code,code)
    if code not in CATALOG:code="INTERNAL_ERROR"
    if code=="ACCESS_DENIED" and hide_denied is True:code="RESOURCE_NOT_FOUND"
    status,title,retry=CATALOG[code]
    return Problem(code,status,title,safe_correlation(correlation_id),retry)
