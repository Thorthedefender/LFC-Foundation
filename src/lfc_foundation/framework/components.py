"""Lifecycle contracts and validated registration metadata."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import re
from typing import Callable, Protocol
from .context import Context
from .errors import FrameworkError

_NAME = re.compile(r"[a-z][a-z0-9_.-]{0,79}")


class State(str, Enum):
    NEW="NEW"
    CONFIG_VALIDATED="CONFIG_VALIDATED"
    ASSEMBLED="ASSEMBLED"
    STARTING="STARTING"
    READY="READY"
    DEGRADED="DEGRADED"
    DRAINING="DRAINING"
    STOPPED="STOPPED"
    FAILED="FAILED"


class Component(Protocol):
    def start(self, context: Context) -> None: ...
    def stop(self, context: Context) -> None: ...
    def healthy(self, context: Context) -> bool: ...


def _check_name(name):
    return type(name) is str and _NAME.fullmatch(name) is not None


def _check_dependencies(dependencies):
    return (type(dependencies) is tuple and all(_check_name(x) for x in dependencies)
            and len(set(dependencies)) == len(dependencies))


@dataclass(frozen=True)
class ComponentSpec:
    name: str
    component: Component
    dependencies: tuple[str, ...] = ()
    required: bool = True

    def __post_init__(self):
        if not _check_name(self.name) or not _check_dependencies(self.dependencies) or type(self.required) is not bool:
            raise FrameworkError("COMPONENT_SPEC", "Invalid component declaration.")
        if not all(callable(getattr(self.component, method, None)) for method in ("start","stop","healthy")):
            raise FrameworkError("COMPONENT_INTERFACE", "Component lacks lifecycle methods.")


@dataclass(frozen=True)
class OperationSpec:
    name: str
    dependencies: tuple[str, ...]
    authorize: Callable[[object, object], bool]
    handler: Callable[[Context, object], object]
    request_schema: dict
    response_schema: dict

    def __post_init__(self):
        if not _check_name(self.name) or not _check_dependencies(self.dependencies):
            raise FrameworkError("OPERATION_SPEC", "Invalid operation declaration.")
        if not callable(self.authorize) or not callable(self.handler):
            raise FrameworkError("OPERATION_SPEC", "Explicit authorizer and handler required.")
