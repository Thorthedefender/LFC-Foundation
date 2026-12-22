"""Bounded retry policy with injected clocks and jitter for reproducible tests."""
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from math import isfinite
import random
import time
from .errors import CommunicationError

RETRY_STATUSES=frozenset({429,502,503,504})


@dataclass(frozen=True)
class RetryPolicy:
    attempts:int=3
    base_delay:float=0.1
    max_delay:float=2.0
    jitter:float=0.25

    def __post_init__(self):
        if (type(self.attempts) is not int or not 1<=self.attempts<=5
            or any(type(v) not in (int,float) or not 0<=v<=10 or not isfinite(v)
                   for v in (self.base_delay,self.max_delay,self.jitter))
            or self.base_delay>self.max_delay or self.jitter>1):
            raise CommunicationError("INVALID_RETRY","Invalid bounded retry policy.")

    def delay(self, attempt, retry_after=None, *, wall_clock=time.time, random_value=random.random):
        # Server-requested delay may exceed local backoff cap; caller's total deadline wins.
        if type(attempt) is not int or not 1<=attempt<=5:
            raise CommunicationError('INVALID_RETRY','Invalid attempt number.')
        number=random_value()
        if type(number) not in (int,float) or not 0<=number<=1:
            raise CommunicationError("INVALID_RETRY","Invalid jitter source.")
        delay=min(self.max_delay,self.base_delay*(2**(attempt-1))*(1+self.jitter*number))
        server=parse_retry_after(retry_after,wall_clock=wall_clock)
        return max(delay,server) if server is not None else delay


def parse_retry_after(value,*,wall_clock=time.time):
    if type(value) is not str or len(value)>128 or not value.isascii():
        return None
    if value.isdecimal():
        # Long values safely exceed any allowed client deadline; no huge integer conversion.
        return float(int(value)) if len(value)<=8 else 1e8
    try:
        dt=parsedate_to_datetime(value)
        if dt.tzinfo is None:
            return None
        return max(0,dt.timestamp()-wall_clock())
    except (TypeError,ValueError,OverflowError,OSError):
        return None
