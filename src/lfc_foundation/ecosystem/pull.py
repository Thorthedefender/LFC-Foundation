"""Cooperative periodic test pull fallback using the exact locked host engine."""
from dataclasses import dataclass
from threading import Event

from .engine import HostUpdater

_SUCCESS = frozenset({"activated", "current", "rollback-verified", "replay-denied"})
_FAILURE = frozenset({"busy", "preflight-denied", "unavailable"})


@dataclass(frozen=True)
class PullPolicy:
    interval_seconds: int = 900
    max_backoff_seconds: int = 3600

    def __post_init__(self):
        if (type(self.interval_seconds) is not int or type(self.max_backoff_seconds) is not int
                or not 1 <= self.interval_seconds <= self.max_backoff_seconds <= 86400):
            raise ValueError("Invalid test pull policy.")


def _next_delay(result, policy, failures):
    if result in _SUCCESS:
        return policy.interval_seconds, 0
    if result in _FAILURE:
        failures = min(failures + 1, 17)
        return min(policy.max_backoff_seconds, policy.interval_seconds * (2 ** failures)), failures
    return None, failures


def run_periodic_pull(updater, stop, policy=PullPolicy(), *, profile):
    """Immediate check, then cooperative backoff until stop/manual recovery.

    No daemon/service registration, background thread creation, network
    configuration, or automatic clearing of a manual-recovery gate. The caller
    explicitly owns the worker lifecycle. The same updater lock protects push.
    """
    if profile != "test" or type(updater) is not HostUpdater or type(stop) is not Event or type(policy) is not PullPolicy:
        raise ValueError("Explicit isolated periodic pull required.")
    failures = 0
    while not stop.is_set():
        try:
            result = updater.poll_once()
        except Exception:
            result = "unavailable"
        delay, failures = _next_delay(result, policy, failures)
        if delay is None:
            return "manual-recovery-required"
        if stop.wait(delay):
            break
    return "stopped"
