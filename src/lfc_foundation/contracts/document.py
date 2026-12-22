"""Compile the LFC profile of OpenAPI 3.1.1 provider contracts."""
from __future__ import annotations
from dataclasses import dataclass
import re

from .errors import ContractError
from .schema import compile_schema, valid_name
from ..governance.common import REPO_NAMES, semver

_METHODS = {"get", "post", "put", "patch", "delete"}
_SEGMENT = re.compile(r"(?:[A-Za-z0-9_~-][A-Za-z0-9._~-]*|\{[A-Za-z_][A-Za-z0-9_-]*\})")
_CAP = re.compile(r"[a-z][a-z0-9_.-]{0,79}")
_STATUS = re.compile(r"[2-5][0-9]{2}")


@dataclass(frozen=True)
class Operation:
    id: str
    parameters: dict
    request: tuple[bool, dict] | None
    responses: dict
    security: tuple[str, ...]
    permissions: tuple[str, ...]


@dataclass(frozen=True)
class Contract:
    provider: str
    version: str
    capabilities: tuple[str, ...]
    operations: dict
    security_schemes: dict

    def operation(self, op_id: str) -> Operation:
        for op in self.operations.values():
            if op.id == op_id:
                return op
        raise ContractError("UNKNOWN_OPERATION", "Operation not found.")


def _error(code="CONTRACT_PROFILE", message="Unsupported or invalid contract structure."):
    raise ContractError(code, message)


def _object(obj, required, allowed=None):
    if type(obj) is not dict or not required <= set(obj) or set(obj) - (required if allowed is None else allowed):
        _error()
    return obj


def _text(obj):
    return type(obj) is str and 0 < len(obj.strip()) <= 1000 and obj == obj.strip()


def _codes(value):
    if type(value) is not list or not all(type(x) is str and _CAP.fullmatch(x) for x in value) or len(set(value)) != len(value):
        _error("CONTRACT_CAPABILITIES", "Expected unique capability codes.")
    return tuple(sorted(value))


def _route(path):
    if type(path) is not str or not path.startswith("/") or len(path)>200:
        _error("CONTRACT_PATH", "Invalid route.")
    parts = path[1:].split("/")
    if not all(_SEGMENT.fullmatch(p) and p not in (".", "..") for p in parts):
        _error("CONTRACT_PATH", "Invalid route.")
    names = [p[1:-1] for p in parts if p.startswith("{")]
    if len(names) != len(set(names)):
        _error("CONTRACT_PATH", "Duplicate path placeholder.")
    return set(names)


def _body(content, schemas):
    _object(content, {"application/json"})
    media = _object(content["application/json"], {"schema"})
    return compile_schema(media["schema"], schemas)


def _security(value, schemes):
    if value == [] and type(value) is list:
        return ()
    if type(value) is not list or len(value)!=1 or type(value[0]) is not dict or len(value[0])!=1:
        _error("CONTRACT_SECURITY", "Explicit public or single bearer scheme required.")
    name, scopes = next(iter(value[0].items()))
    if name not in schemes or scopes != [] or type(scopes) is not list:
        _error("CONTRACT_SECURITY", "Unknown/unsupported security requirement.")
    return (name,)


def _parameters(params, path_names, schemas):
    if type(params) is not list or len(params)>64:
        _error()
    found, bound = {}, set()
    for p in params:
        _object(p, {"name","in","required","schema"})
        name, location, required = p["name"],p["in"],p["required"]
        if not valid_name(name) or location not in ("path","query") or type(required) is not bool:
            _error("CONTRACT_PARAMETER", "Invalid parameter.")
        key=(location,name)
        if key in found:
            _error("CONTRACT_PARAMETER", "Duplicate parameter.")
        if location=="path":
            if not required or name not in path_names:
                _error("CONTRACT_PARAMETER", "Path parameter must bind and be required.")
            bound.add(name)
        schema=compile_schema(p["schema"],schemas)
        if schema["type"] not in ("string","integer","boolean"):
            _error("CONTRACT_PARAMETER", "Only scalar parameters are supported.")
        found[key]=(required,schema)
    if bound != path_names:
        _error("CONTRACT_PARAMETER", "All path placeholders require explicit parameters.")
    return found


def _operation(raw, path_names, schemas, schemes):
    required={"operationId","security","x-lfc-permissions","responses"}
    _object(raw, required, required | {"parameters","requestBody","description","summary"})
    opid=raw["operationId"]
    if not valid_name(opid):
        _error("CONTRACT_OPERATION", "Invalid operation identifier.")
    security=_security(raw["security"],schemes)
    permissions=_codes(raw["x-lfc-permissions"])
    if bool(security) != bool(permissions):
        _error("CONTRACT_SECURITY", "Protected operations require explicit permissions and public operations none.")
    params=_parameters(raw.get("parameters",[]),path_names,schemas)
    request=None
    if "requestBody" in raw:
        body=_object(raw["requestBody"],{"required","content"})
        if type(body["required"]) is not bool:
            _error()
        request=(body["required"],_body(body["content"],schemas))
    responses=raw["responses"]
    if type(responses) is not dict or not responses or not all(type(k) is str and _STATUS.fullmatch(k) for k in responses):
        _error("CONTRACT_RESPONSE", "Expected explicit HTTP status response map.")
    if not any(k.startswith("2") for k in responses):
        _error("CONTRACT_RESPONSE", "A success response is required.")
    compiled={}
    for status,response in responses.items():
        _object(response,{"description"},{"description","content"})
        if not _text(response["description"]):
            _error("CONTRACT_RESPONSE", "Response description required.")
        if status in ("204","304") and "content" in response:
            _error("CONTRACT_RESPONSE", "No content allowed for this response.")
        compiled[status]=_body(response["content"],schemas) if "content" in response else None
    return Operation(opid,params,request,compiled,security,permissions)


def compile_contract(doc):
    """Validate only the documented LFC OpenAPI subset; never silently ignore keywords."""
    req={"openapi","info","paths","components","x-lfc-provider","x-lfc-capabilities"}
    _object(doc,req)
    if doc["openapi"]!="3.1.1":
        _error("CONTRACT_VERSION", "OpenAPI 3.1.1 profile required.")
    provider=doc["x-lfc-provider"]
    if type(provider) is not str or provider not in REPO_NAMES:
        _error("CONTRACT_PROVIDER", "Provider outside LFC scope.")
    info=_object(doc["info"],{"title","version"},{"title","version","description"})
    if not _text(info["title"]) or not semver(info["version"]):
        _error("CONTRACT_VERSION", "Title and exact semantic version required.")
    capabilities=_codes(doc["x-lfc-capabilities"])
    components=_object(doc["components"],set(),{"schemas","securitySchemes"})
    schemas,schemes=components.get("schemas",{}),components.get("securitySchemes",{})
    if type(schemas) is not dict or len(schemas)>128 or not all(valid_name(x) for x in schemas):
        _error()
    for schema in schemas.values():
        compile_schema(schema,schemas)
    if type(schemes) is not dict or len(schemes)>16:
        _error()
    for name,s in schemes.items():
        if not valid_name(name):
            _error()
        _object(s,{"type","scheme"},{"type","scheme","bearerFormat"})
        if s["type"]!="http" or s["scheme"]!="bearer" or ("bearerFormat" in s and not _text(s["bearerFormat"])):
            _error("CONTRACT_SECURITY","Only the bearer scheme profile is supported.")
    paths=doc["paths"]
    if type(paths) is not dict or not paths or len(paths)>128:
        _error()
    operations,ids,skeletons={},set(),set()
    for path,methods in paths.items():
        names=_route(path)
        skeleton=re.sub(r"\{[^}]+\}", "{}", path)
        if skeleton in skeletons:
            _error("CONTRACT_PATH", "Ambiguous templated route.")
        skeletons.add(skeleton)
        if type(methods) is not dict or not methods or not set(methods)<=_METHODS:
            _error("CONTRACT_METHOD", "Unsupported HTTP method or path property.")
        for method,raw in methods.items():
            op=_operation(raw,names,schemas,schemes)
            if op.id in ids:
                _error("CONTRACT_OPERATION", "Duplicate operation identifier.")
            if method=="get" and op.request is not None:
                _error("CONTRACT_OPERATION", "Retrieval operation cannot have a request body in this profile.")
            ids.add(op.id)
            operations[(path,method)]=op
    return Contract(provider,info["version"],capabilities,operations,{k: dict(v) for k,v in schemes.items()})
