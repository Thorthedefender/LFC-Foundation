"""Correlated JSON client with bounded safe retries and unknown-outcome handling."""
from __future__ import annotations
from dataclasses import dataclass, field
from math import isfinite
import time

from ..framework.context import CancellationToken, Deadline
from ..framework.errors import FrameworkError
from ..values import ValueContractError, encode_canonical, new_id, parse_id
from .errors import CommunicationError, TransportError
from .json_body import decode_body
from .retry import RETRY_STATUSES, RetryPolicy
from .types import Request, Response, Transport


_NO_PAYLOAD=object()


@dataclass(frozen=True)
class ClientResult:
    status:int
    correlation_id:str
    attempts:int
    value:object=field(repr=False)


class ApiClient:
    def __init__(self, transport:Transport, *, retry=RetryPolicy(), clock=time.monotonic,
                 sleep=time.sleep, wall_clock=time.time, random_value=None):
        if not callable(getattr(transport,"send",None)) or type(retry) is not RetryPolicy:
            raise CommunicationError("INVALID_CLIENT","Invalid transport or retry policy.")
        self.transport=transport
        self.retry=retry
        self.clock=clock
        self.sleep=sleep
        self.wall_clock=wall_clock
        self.random_value=random_value

    def request(self,method,path,*,payload=_NO_PAYLOAD,correlation_id=None,idempotency_key=None,
                provider_idempotent=False,authorization=None,timeout=10.0,cancellation=None):
        if type(provider_idempotent) is not bool:
            raise CommunicationError("INVALID_IDEMPOTENCY","Explicit provider idempotency capability required.")
        if type(timeout) not in (int,float) or not 0<timeout<=300 or not isfinite(timeout):
            raise CommunicationError("INVALID_TIMEOUT","Expected positive bounded timeout.")
        token=cancellation if cancellation is not None else CancellationToken()
        if type(token) is not CancellationToken:
            raise CommunicationError("INVALID_CANCELLATION","Invalid cancellation token.")
        try:
            correlation=new_id() if correlation_id is None else parse_id(correlation_id)
            if idempotency_key is not None:
                parse_id(idempotency_key)
            body=None if payload is _NO_PAYLOAD else encode_canonical(payload)
        except ValueContractError as exc:
            raise CommunicationError("INVALID_REQUEST","Invalid request value or correlation identifier.") from exc
        headers={"Accept":"application/json, application/problem+json","X-Correlation-ID":correlation}
        if body is not None:
            headers["Content-Type"]="application/json"
        if idempotency_key is not None:
            headers["Idempotency-Key"]=idempotency_key
        if provider_idempotent and idempotency_key is None:
            raise CommunicationError("INVALID_IDEMPOTENCY","Idempotent mutation requires a canonical key.")
        if authorization is not None:
            if type(authorization) is not str or not authorization.startswith("Bearer ") or len(authorization)<=7:
                raise CommunicationError("INVALID_AUTHORIZATION","Expected scoped bearer credential from caller.")
            headers["Authorization"]=authorization
        request=Request(method,path,headers,body)
        safe_method=method in ("GET","HEAD")
        can_retry=safe_method or (provider_idempotent and idempotency_key is not None)
        deadline=Deadline.after(timeout,self.clock)
        attempts=0
        unknown=False
        def failure(code,message,status=None):
            return CommunicationError(code,message,correlation_id=correlation,status=status,attempts=attempts)
        for attempt in range(1,self.retry.attempts+1):
            try:
                token_check=token.cancelled
                deadline.check()
                if token_check:
                    raise FrameworkError("CANCELLED","Request cancelled.")
            except FrameworkError as exc:
                raise failure("OUTCOME_UNKNOWN" if unknown else exc.code,
                              "Mutation outcome unknown; reconcile." if unknown else str(exc)) from exc
            remaining=deadline.expires-self.clock()
            if remaining<=0:
                raise failure("OUTCOME_UNKNOWN" if unknown else "DEADLINE_EXCEEDED","Request deadline reached.")
            attempts=attempt
            delay_header=None
            try:
                response=self.transport.send(request,remaining)
                if type(response) is not Response:
                    raise TransportError(transient=False)
            except TransportError as exc:
                unknown=unknown or not safe_method
                if not exc.transient or not can_retry or attempts>=self.retry.attempts:
                    raise failure("OUTCOME_UNKNOWN" if unknown else "TRANSPORT_FAILED",
                                  "Mutation outcome unknown; reconcile." if unknown else "Communication failed.") from exc
            except Exception as exc:
                raise failure("TRANSPORT_FAILED" if safe_method else "OUTCOME_UNKNOWN","Unexpected transport failure.") from exc
            else:
                # Overall budget also checked after a blocking adapter returns.
                if token.cancelled or self.clock()>=deadline.expires:
                    unknown=unknown or not safe_method
                    raise failure("OUTCOME_UNKNOWN" if unknown else ("CANCELLED" if token.cancelled else "DEADLINE_EXCEEDED"),
                                  "Mutation outcome unknown; reconcile." if unknown else "Request deadline or cancellation reached.")
                status=response.status
                returned=response.headers.get("x-correlation-id")
                if returned is not None and returned != correlation:
                    unknown=unknown or not safe_method
                    raise failure("OUTCOME_UNKNOWN" if unknown else "CORRELATION_MISMATCH","Unexpected response correlation.",status)
                if 200<=status<300:
                    try:
                        if status==204 or method=="HEAD":
                            if response.body:
                                raise CommunicationError("INVALID_RESPONSE","Unexpected response content.")
                            value=None
                        else:
                            media=response.headers.get("content-type","").split(";",1)[0].strip().lower()
                            if media!="application/json":
                                raise CommunicationError("INVALID_RESPONSE","Expected JSON response.")
                            value=decode_body(response.body)
                    except CommunicationError as exc:
                        raise failure("OUTCOME_UNKNOWN" if not safe_method else "INVALID_RESPONSE",
                                      "Mutation outcome unknown; reconcile." if not safe_method else "Invalid response.",status) from exc
                    return ClientResult(status,correlation,attempts,value)
                if status in RETRY_STATUSES:
                    unknown=unknown or not safe_method
                    delay_header=response.headers.get("retry-after")
                    if not can_retry or attempts>=self.retry.attempts:
                        raise failure("OUTCOME_UNKNOWN" if unknown else "UPSTREAM_UNAVAILABLE",
                                      "Mutation outcome unknown; reconcile." if unknown else "Provider temporarily unavailable.",status)
                else:
                    # Never follow redirects; never expose upstream response body.
                    raise failure("OUTCOME_UNKNOWN" if unknown or (not safe_method and (status>=500 or 300<=status<400)) else "HTTP_ERROR",
                                  "Provider did not return success.",status)
            opts={"wall_clock":self.wall_clock}
            if self.random_value is not None:
                opts["random_value"]=self.random_value
            delay=self.retry.delay(attempt,delay_header,**opts)
            if delay>=deadline.expires-self.clock():
                raise failure("OUTCOME_UNKNOWN" if unknown else "DEADLINE_EXCEEDED","Retry exceeds remaining deadline.")
            # Wait in bounded slices to observe cooperative cancellation.
            end=self.clock()+delay
            while self.clock()<end:
                if token.cancelled:
                    raise failure("OUTCOME_UNKNOWN" if unknown else "CANCELLED","Request cancelled while awaiting retry.")
                self.sleep(min(0.1,end-self.clock()))
        raise failure("TRANSPORT_FAILED","Retry budget exhausted.")
