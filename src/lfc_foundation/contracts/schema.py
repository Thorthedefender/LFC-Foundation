"""Compile a deliberately strict, nonrecursive JSON Schema profile."""
from __future__ import annotations
import re
from .errors import ContractError
from ..values import MAX_MINOR, ValueContractError, encode_canonical, parse_id, parse_timestamp

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,79}")
_TYPES = {"object", "array", "string", "integer", "boolean", "null"}
_LIMITS = {
    "object": {"properties", "required", "additionalProperties"},
    "array": {"items", "minItems", "maxItems"},
    "string": {"minLength", "maxLength", "format", "enum"},
    "integer": {"minimum", "maximum", "enum"},
    "boolean": {"enum"},
    "null": {"enum"},
}
_META = {"title", "description"}
_MAX_DEPTH = 24
_MAX_COMPONENTS = 128


def fail(code="SCHEMA_INVALID", message="Invalid or unsupported schema profile.", path="$"):
    raise ContractError(code, message, path)


def valid_name(v):
    return type(v) is str and _NAME.fullmatch(v) is not None


def _bounded_int(value, lo, hi):
    return type(value) is int and lo <= value <= hi


def _limits(schema, lo_key, hi_key, d_lo, d_hi):
    low, high = schema.get(lo_key, d_lo), schema.get(hi_key, d_hi)
    if not _bounded_int(low, d_lo, d_hi) or not _bounded_int(high, d_lo, d_hi) or low > high:
        fail("SCHEMA_CONSTRAINT", "Invalid constraint bounds.")
    return low, high


def _validate_components(components):
    if type(components) is not dict or len(components) > _MAX_COMPONENTS or not all(valid_name(k) for k in components):
        fail("SCHEMA_COMPONENTS", "Invalid component schema map.")


def compile_schema(schema, components=None):
    """Resolve local refs, reject unknown keywords/cycles, return normalized schema."""
    if components is None:
        components = {}
    _validate_components(components)
    return _compile(schema, components, [], 0, [0])


def _compile(schema, components, stack, depth, count):
    count[0] += 1
    if depth > _MAX_DEPTH or count[0] > 4096 or type(schema) is not dict:
        fail()
    if "$ref" in schema:
        ref = schema["$ref"]
        prefix = "#/components/schemas/"
        if set(schema) != {"$ref"} or type(ref) is not str or not ref.startswith(prefix):
            fail("SCHEMA_REF", "Only a standalone local component reference is supported.")
        name = ref[len(prefix):]
        if not valid_name(name) or name not in components or name in stack:
            fail("SCHEMA_REF", "Missing or recursive component reference.")
        return _compile(components[name], components, [*stack, name], depth+1, count)
    kind = schema.get("type")
    if type(kind) is not str or kind not in _TYPES or set(schema) - ({"type"} | _META | _LIMITS[kind]):
        fail("UNSUPPORTED_KEYWORD", "Unsupported schema type or keyword.")
    for key in _META & set(schema):
        if type(schema[key]) is not str or len(schema[key]) > 1000:
            fail("SCHEMA_METADATA", "Invalid schema metadata.")
    out = {"type": kind}
    if kind == "object":
        props, required, additional = (schema.get(k) for k in ("properties", "required", "additionalProperties"))
        if (type(props) is not dict or len(props) > 128 or not all(valid_name(x) for x in props)
            or type(required) is not list or not all(type(x) is str for x in required)
            or len(set(required)) != len(required) or not set(required) <= set(props)
            or type(additional) is not bool):
            fail("SCHEMA_OBJECT", "Object needs explicit properties, required and additionalProperties.")
        out.update(properties={k: _compile(v, components, stack, depth+1, count) for k, v in props.items()},
                   required=sorted(required), additionalProperties=additional)
    elif kind == "array":
        lo, hi = _limits(schema, "minItems", "maxItems", 0, 10000)
        out.update(items=_compile(schema.get("items"), components, stack, depth+1, count), minItems=lo, maxItems=hi)
    elif kind == "string":
        lo, hi = _limits(schema, "minLength", "maxLength", 0, 16384)
        out.update(minLength=lo,maxLength=hi)
        if "format" in schema:
            if schema["format"] not in ("lfc-uuid", "lfc-utc-millis"):
                fail("SCHEMA_FORMAT", "Unsupported LFC format.")
            out["format"] = schema["format"]
    elif kind == "integer":
        lo,hi = _limits(schema, "minimum", "maximum", -MAX_MINOR, MAX_MINOR)
        out.update(minimum=lo, maximum=hi)
    if "enum" in schema:
        enum = schema["enum"]
        if type(enum) is not list or not enum or len(enum)>128:
            fail("SCHEMA_ENUM", "Enum must contain bounded unique scalar values.")
        encoded = []
        for value in enum:
            validate_payload(out, value)
            encoded.append(encode_canonical(value))
        if len(set(encoded)) != len(encoded):
            fail("SCHEMA_ENUM", "Duplicate enum value.")
        out["enum"] = enum[:]
    return out


def validate_payload(schema, value):
    """Validate a value against an already compiled schema, including global bounds."""
    try:
        encode_canonical(value)  # bounds, type and Unicode checks, not inbound canonical requirement
    except ValueContractError as exc:
        fail("PAYLOAD_VALUE", "Unsupported or out-of-bounds payload value.")
    _validate(schema, value, "$")
    return value


def _validate(schema, value, path):
    kind = schema["type"]
    types = {"object":dict, "array":list, "string":str, "integer":int, "boolean":bool, "null":type(None)}
    if type(value) is not types[kind]:
        fail("PAYLOAD_TYPE", "Payload type mismatch.", path)
    if "enum" in schema and not any(type(x) is type(value) and x == value for x in schema["enum"]):
        fail("PAYLOAD_ENUM", "Value is outside allowed enum.", path)
    if kind == "object":
        if not set(schema["required"]) <= set(value):
            fail("PAYLOAD_REQUIRED", "Required property missing.", path)
        for key, item in value.items():
            if key in schema["properties"]:
                _validate(schema["properties"][key], item, path + "." + key)
            elif not schema["additionalProperties"]:
                fail("PAYLOAD_UNKNOWN_FIELD", "Unexpected property.", path)
    elif kind == "array":
        if not schema["minItems"] <= len(value) <= schema["maxItems"]:
            fail("PAYLOAD_RANGE", "Array length outside bounds.", path)
        for i,item in enumerate(value):
            _validate(schema["items"], item, f"{path}[{i}]")
    elif kind == "string":
        if not schema["minLength"] <= len(value) <= schema["maxLength"]:
            fail("PAYLOAD_RANGE", "String length outside bounds.", path)
        try:
            if schema.get("format") == "lfc-uuid":
                parse_id(value)
            elif schema.get("format") == "lfc-utc-millis":
                parse_timestamp(value)
        except ValueContractError:
            fail("PAYLOAD_FORMAT", "String does not meet LFC format.", path)
    elif kind == "integer" and not schema["minimum"] <= value <= schema["maximum"]:
        fail("PAYLOAD_RANGE", "Integer outside bounds.", path)
