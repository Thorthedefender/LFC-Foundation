"""Conservative backwards compatibility proof over the supported schema subset."""
from __future__ import annotations

from .document import Contract
from .errors import ContractError
from .schema import validate_payload


def accepts_all(superset: dict, subset: dict) -> bool:
    """True only when supported constraints prove subset values are accepted."""
    if superset["type"] != subset["type"]:
        return False
    if "enum" in subset:
        try:
            for value in subset["enum"]:
                validate_payload(superset, value)
            return True
        except ContractError:
            return False
    if "enum" in superset:
        return False   # conservative; no proof of restricted range equaling enum
    kind = superset["type"]
    if kind == "integer":
        return superset["minimum"] <= subset["minimum"] and superset["maximum"] >= subset["maximum"]
    if kind == "string":
        return (superset["minLength"] <= subset["minLength"] and superset["maxLength"] >= subset["maxLength"]
                and ("format" not in superset or superset["format"] == subset.get("format")))
    if kind == "array":
        return (superset["minItems"] <= subset["minItems"] and superset["maxItems"] >= subset["maxItems"]
                and accepts_all(superset["items"], subset["items"]))
    if kind == "object":
        if not set(superset["required"]) <= set(subset["required"]):
            return False
        up, down = superset["properties"], subset["properties"]
        if subset["additionalProperties"] and (
                not superset["additionalProperties"] or not set(up) <= set(down)):
            return False
        for key, property_schema in down.items():
            if key not in up:
                if not superset["additionalProperties"]:
                    return False
            elif not accepts_all(up[key],property_schema):
                return False
    return True


def _major(version):
    return int(version.split(".",1)[0])


def _precedence(version):
    without_build=version.split('+',1)[0]
    core,sep,pre=without_build.partition('-')
    numbers=tuple(map(int,core.split('.')))
    rank=(0,)+tuple((0,int(x)) if x.isdigit() else (1,x) for x in pre.split('.')) if sep else (1,)
    return numbers,rank


def compare_contracts(old: Contract, new: Contract) -> dict:
    """Old request values must remain accepted and new responses safe for old readers."""
    issues=[]
    def add(code, operation, message):
        issues.append({"code":code,"operation":operation,"message":message})
    if _precedence(new.version)<_precedence(old.version):
        add('VERSION_DOWNGRADE','contract','Provider version moved backwards.')
    if _precedence(new.version)==_precedence(old.version) and (old.capabilities!=new.capabilities or old.operations!=new.operations or old.security_schemes!=new.security_schemes):
        add('VERSION_REUSED','contract','Changed contract requires a new version precedence.')
    if old.provider != new.provider:
        add("PROVIDER_CHANGED","contract","Provider authority changed.")
    if _major(old.version) != _major(new.version):
        add("MAJOR_CHANGED","contract","Different major version is not in-place compatible.")
    if not set(old.capabilities) <= set(new.capabilities):
        add("CAPABILITY_REMOVED","contract","A previously declared capability disappeared.")
    for route, prior in old.operations.items():
        current=new.operations.get(route)
        if current is None:
            add("OPERATION_REMOVED",prior.id,"Existing route/method removed.")
            continue
        if prior.id != current.id:
            add("OPERATION_ID_CHANGED",prior.id,"Operation identifier changed.")
        if ((prior.security,prior.permissions)!=(current.security,current.permissions)
                or any(old.security_schemes.get(name)!=new.security_schemes.get(name) for name in prior.security)):
            add("SECURITY_CHANGED",prior.id,"Security or permission contract changed; review required.")
        for key,(required,schema) in prior.parameters.items():
            pair=current.parameters.get(key)
            if pair is None or (not required and pair[0]) or not accepts_all(pair[1],schema):
                add("REQUEST_PARAMETER_BREAK",prior.id,"Existing request parameter no longer accepted.")
        for key,(required,_schema) in current.parameters.items():
            if required and key not in prior.parameters:
                add("REQUEST_PARAMETER_BREAK",prior.id,"New required request parameter.")
        if prior.request is None:
            if current.request and current.request[0]:
                add("REQUEST_BODY_BREAK",prior.id,"New required request body.")
        elif current.request is None or (not prior.request[0] and current.request[0]) or not accepts_all(current.request[1],prior.request[1]):
            add("REQUEST_BODY_BREAK",prior.id,"Old request body no longer proven accepted.")
        for status,schema in prior.responses.items():
            if status not in current.responses:
                add("RESPONSE_STATUS_BREAK",prior.id,"Documented response status removed.")
            else:
                result=current.responses[status]
                if (schema is None)!=(result is None) or (schema is not None and not accepts_all(schema,result)):
                    add("RESPONSE_BODY_BREAK",prior.id,"New response not proven compatible with old reader.")
        if not set(current.responses)<=set(prior.responses):
            add("RESPONSE_STATUS_BREAK",prior.id,"New response status not declared to old consumer.")
    return {"compatible":not issues,"issue_count":len(issues),"issues":issues}
