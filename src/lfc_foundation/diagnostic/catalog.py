"""Finite safe error/event vocabulary; raw exception text is never emitted."""
from types import MappingProxyType

# Public HTTP mapping; domain extensions require reviewed codes and tests.
CATALOG=MappingProxyType({
"VALIDATION_FAILED":(400,"Request validation failed.",False),
"UNSUPPORTED_MEDIA":(415,"Unsupported media type.",False),
"AUTHENTICATION_REQUIRED":(401,"Authentication required.",False),
"ACCESS_DENIED":(403,"Access denied.",False),
"RESOURCE_NOT_FOUND":(404,"Resource not found.",False),
"STATE_CONFLICT":(409,"Resource state conflict.",False),
"IDEMPOTENCY_CONFLICT":(409,"Operation key conflict.",False),
"CAPACITY_UNAVAILABLE":(409,"Capacity unavailable.",False),
"UNSUPPORTED_CONTRACT":(400,"Contract is not supported.",False),
"RATE_LIMITED":(429,"Request rate limited.",True),
"DEPENDENCY_UNAVAILABLE":(503,"Required dependency unavailable.",True),
"NOT_READY":(503,"Service is not ready.",True),
"OUTCOME_UNKNOWN":(503,"Operation outcome uncertain; reconcile authoritative status.",False),
"INTERNAL_ERROR":(500,"Internal service error.",False),
"CONFIG_INVALID":(400,"Configuration validation failed.",False),
"CANCELLED":(409,"Operation cancelled.",False),
"DEADLINE_EXCEEDED":(504,"Operation deadline reached.",False),
})
ERROR_MAP=MappingProxyType({
"INVALID_ID":"VALIDATION_FAILED","INVALID_TIMESTAMP":"VALIDATION_FAILED",
"INVALID_AMOUNT":"VALIDATION_FAILED","INVALID_MONEY":"VALIDATION_FAILED","UNSUPPORTED_CURRENCY":"VALIDATION_FAILED",
"CURRENCY_MISMATCH":"VALIDATION_FAILED","INVALID_CANONICAL_JSON":"VALIDATION_FAILED",
"PAYLOAD_INVALID":"VALIDATION_FAILED","PAYLOAD_TYPE":"VALIDATION_FAILED","PAYLOAD_REQUIRED":"VALIDATION_FAILED",
"PAYLOAD_UNKNOWN_FIELD":"VALIDATION_FAILED","PAYLOAD_FORMAT":"VALIDATION_FAILED",
"PAYLOAD_RANGE":"VALIDATION_FAILED","PAYLOAD_ENUM":"VALIDATION_FAILED","PAYLOAD_VALUE":"VALIDATION_FAILED",
"TOKEN_INVALID":"AUTHENTICATION_REQUIRED","TOKEN_INACTIVE":"AUTHENTICATION_REQUIRED","TOKEN_EXPIRED":"AUTHENTICATION_REQUIRED",
"TRUST_MISMATCH":"AUTHENTICATION_REQUIRED","CLAIMS_INVALID":"AUTHENTICATION_REQUIRED",
"STAFF_ASSURANCE":"ACCESS_DENIED","SUBJECT_DENIED":"ACCESS_DENIED","IDENTITY_UNAVAILABLE":"DEPENDENCY_UNAVAILABLE",
"FLOW_INVALID":"AUTHENTICATION_REQUIRED","FLOW_BINDING":"AUTHENTICATION_REQUIRED","REFRESH_REPLAY":"AUTHENTICATION_REQUIRED",
"TRANSPORT_FAILED":"DEPENDENCY_UNAVAILABLE","UPSTREAM_UNAVAILABLE":"DEPENDENCY_UNAVAILABLE",
"INVALID_RESPONSE":"DEPENDENCY_UNAVAILABLE","CORRELATION_MISMATCH":"DEPENDENCY_UNAVAILABLE",
"VERSION_NOT_TESTED":"UNSUPPORTED_CONTRACT","CAPABILITY_MISSING":"UNSUPPORTED_CONTRACT",
})
EVENTS=frozenset({"operation.finished","operation.rejected","operation.uncertain","service.started",
                  "service.stopped","service.health","dependency.degraded","configuration.rejected"})
SEVERITIES=frozenset({"DEBUG","INFO","WARN","ERROR","CRITICAL"})
OUTCOMES=frozenset({"success","denied","failure","pending","degraded","unavailable"})
HEALTH=frozenset({"ready","not_ready","degraded","unknown"})
