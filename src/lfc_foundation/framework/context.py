"""Declared dependency access and cooperative deadlines/cancellation."""
from __future__ import annotations

from dataclasses import dataclass
from math import isfinite
from threading import Event
from time import monotonic
from types import MappingProxyType
from typing import Callable, Mapping
from ..config import Config
from .errors import FrameworkError


class CancellationToken:
    def __init__(self):
        self._event = Event()

    def cancel(self):
        self._event.set()

    @property
    def cancelled(self):
        return self._event.is_set()


@dataclass(frozen=True)
class Deadline:
    expires: float
    clock: Callable[[], float]

    @classmethod
    def after(cls, seconds: float, clock=monotonic):
        if type(seconds) not in (int, float) or not 0 < seconds <= 300 or not isfinite(seconds):
            raise FrameworkError("INVALID_TIMEOUT", "Timeout must be finite and between zero and 300 seconds.")
        return cls(clock() + seconds, clock)

    def check(self):
        if self.clock() >= self.expires:
            raise FrameworkError("DEADLINE_EXCEEDED", "Operation deadline reached.")


@dataclass(frozen=True)
class Context:
    config: Config
    _dependencies: Mapping[str, object]
    cancellation: CancellationToken
    deadline: Deadline

    @classmethod
    def create(cls, config, dependencies, cancellation, deadline):
        return cls(config, MappingProxyType(dict(dependencies)), cancellation, deadline)

    def checkpoint(self):
        if self.cancellation.cancelled:
            raise FrameworkError("CANCELLED", "Operation cancelled.")
        self.deadline.check()

    def require(self, name: str):
        if type(name) is not str or name not in self._dependencies:
            raise FrameworkError("DEPENDENCY_UNDECLARED", "Dependency is not declared or available.")
        return self._dependencies[name]
