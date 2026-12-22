"""Serial lifecycle state machine; adapters remain external to the core."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict
from threading import Lock
from time import monotonic
from ..config import Config, ConfigError, validate_config
from ..contracts import ContractError, compile_schema, validate_payload
from .components import ComponentSpec, OperationSpec, State
from .context import CancellationToken, Context, Deadline
from .errors import FrameworkError
from .graph import dependency_order


class Application:
    """Single active lifecycle/dispatch call. Deadlines are cooperative, not preemption."""

    def __init__(self, config: Config, *, clock=monotonic):
        self._config = config
        self.clock = clock
        self._state = State.NEW
        self._components = {}
        self._operations = {}
        self._schemas = {}
        self._order = ()
        self._active = []
        self._health_status = {}
        self._cleanup_failures = []
        self._cleanup_timeout = False
        self._lock = Lock()

    @property
    def state(self):
        return self._state

    @property
    def config(self):
        return self._config

    @contextmanager
    def _exclusive(self):
        if not self._lock.acquire(blocking=False):
            raise FrameworkError("BUSY","Framework call already active; cancel cooperatively and retry.")
        try:
            yield
        finally:
            self._lock.release()

    def _ensure_new(self):
        if self._state != State.NEW:
            raise FrameworkError("REGISTRY_CLOSED","Registration is closed after assembly begins.")

    def add_component(self, spec: ComponentSpec):
        with self._exclusive():
            self._ensure_new()
            if (type(spec) is not ComponentSpec or spec.name in self._components
                    or any(other.component is spec.component for other in self._components.values())):
                raise FrameworkError("DUPLICATE_COMPONENT","Invalid or duplicate component.")
            self._components[spec.name]=spec

    def add_operation(self, spec: OperationSpec):
        with self._exclusive():
            self._ensure_new()
            if type(spec) is not OperationSpec or spec.name in self._operations:
                raise FrameworkError("DUPLICATE_OPERATION","Invalid or duplicate operation.")
            try:
                self._schemas[spec.name]=(compile_schema(spec.request_schema),compile_schema(spec.response_schema))
            except ContractError as exc:
                raise FrameworkError("OPERATION_SCHEMA","Operation schema validation failed.") from exc
            self._operations[spec.name]=spec

    def assemble(self):
        with self._exclusive():
            self._assemble()

    def _assemble(self):
        self._ensure_new()
        try:
            if type(self._config) is not Config:
                raise ConfigError("Invalid configuration type.")
            self._config=validate_config(asdict(self._config))
            self._state=State.CONFIG_VALIDATED
            self._order=dependency_order(self._components,self._operations)
            self._state=State.ASSEMBLED
        except ConfigError as exc:
            self._state=State.FAILED
            raise FrameworkError("CONFIG_INVALID","Application configuration failed validation.") from exc
        except FrameworkError:
            self._state=State.FAILED
            raise

    def _ctx(self, names, token, deadline):
        available={name:self._components[name].component for name in names if name in self._active}
        return Context.create(self._config,available,token,deadline)

    def _cleanup(self, names, deadline):
        failures=[]
        # A new token ensures rollback can proceed after cancellation of startup/operation.
        token=CancellationToken()
        for name in reversed(names):
            spec=self._components[name]
            try:
                ctx=self._ctx(spec.dependencies,token,deadline)
                # Attempt cleanup even if deadline has expired. Component must honor
                # cooperative deadline; no claim of forcibly terminating Python calls.
                spec.component.stop(ctx)
                self._active.remove(name)
                self._health_status[name]="stopped"
                if deadline.clock() >= deadline.expires:
                    self._cleanup_timeout=True
            except Exception:
                failures.append(name)
                self._health_status[name]="cleanup_failed"
        self._cleanup_failures=failures
        return not failures

    def start(self, *, timeout_seconds=30, cancellation=None):
        with self._exclusive():
            if self._state == State.NEW:
                self._assemble()
            if self._state != State.ASSEMBLED:
                raise FrameworkError("STATE_INVALID","Application is not assembled for startup.")
            token=cancellation if cancellation is not None else CancellationToken()
            if type(token) is not CancellationToken:
                raise FrameworkError("INVALID_CANCELLATION","Invalid cancellation token.")
            deadline=Deadline.after(timeout_seconds,self.clock)
            self._state=State.STARTING
            try:
                for name in self._order:
                    spec=self._components[name]
                    # All declared dependencies must have started, including optional chains.
                    if any(dep not in self._active for dep in spec.dependencies):
                        self._health_status[name]="dependency_unavailable"
                        if spec.required:
                            raise FrameworkError("DEPENDENCY_UNAVAILABLE","Required dependency unavailable.")
                        continue
                    context=self._ctx(spec.dependencies,token,deadline)
                    context.checkpoint()
                    self._active.append(name)    # partial start still receives rollback cleanup
                    try:
                        spec.component.start(context)
                        context.checkpoint()
                        if spec.component.healthy(context) is not True:
                            raise FrameworkError('START_NOT_READY','Started component failed initial readiness.')
                        context.checkpoint()
                        self._health_status[name]="started"
                    except FrameworkError as exc:
                        # Cancellation/deadline applies to entire startup even if optional.
                        if spec.required or exc.code in ("CANCELLED","DEADLINE_EXCEEDED"):
                            raise
                        if not self._cleanup([name],Deadline.after(timeout_seconds,self.clock)):
                            raise FrameworkError("CLEANUP_FAILED","Optional component cleanup failed.")
                        self._health_status[name]="start_failed"
                    except Exception as exc:
                        if spec.required:
                            raise FrameworkError("START_FAILED","Required component startup failed.") from exc
                        if not self._cleanup([name],Deadline.after(timeout_seconds,self.clock)):
                            raise FrameworkError("CLEANUP_FAILED","Optional component cleanup failed.")
                        self._health_status[name]="start_failed"
                token_check=self._ctx((),token,deadline)
                token_check.checkpoint()
                self._state=State.READY
                return self._refresh_health(deadline)
            except Exception as exc:
                self._cleanup(list(self._active),Deadline.after(timeout_seconds,self.clock))
                self._state=State.FAILED
                if isinstance(exc,FrameworkError):
                    raise
                raise FrameworkError("START_FAILED","Application startup failed.") from exc

    def _refresh_health(self, deadline):
        token=CancellationToken()
        for name in self._order:
            if name not in self._active:
                self._health_status.setdefault(name,"unavailable")
                continue
            spec=self._components[name]
            if any(self._health_status.get(d)!="healthy" for d in spec.dependencies):
                self._health_status[name]="dependency_unavailable"
                continue
            ctx=self._ctx(spec.dependencies,token,deadline)
            try:
                ctx.checkpoint()
                healthy=spec.component.healthy(ctx) is True
                ctx.checkpoint()
            except Exception:
                healthy=False
            self._health_status[name]="healthy" if healthy else "unhealthy"
        self._state=State.READY if all(self._health_status.get(n)=="healthy" for n in self._components) else State.DEGRADED
        return self._snapshot()

    def _snapshot(self):
        ready=self._state in (State.READY,State.DEGRADED) and all(
            not spec.required or self._health_status.get(name)=="healthy"
            for name,spec in self._components.items())
        return {"state":self._state.value,"ready":ready,"components":{
            name:self._health_status.get(name,"not_started") for name in self._components
        },"cleanup_failures":list(self._cleanup_failures),"cleanup_deadline_exceeded":self._cleanup_timeout}

    def health(self, *, timeout_seconds=5):
        with self._exclusive():
            if self._state in (State.READY,State.DEGRADED):
                return self._refresh_health(Deadline.after(timeout_seconds,self.clock))
            return self._snapshot()

    def stop(self, *, timeout_seconds=30):
        with self._exclusive():
            if self._state == State.STOPPED:
                return self._snapshot()
            deadline=Deadline.after(timeout_seconds,self.clock)
            self._state=State.DRAINING
            cleaned=self._cleanup(list(self._active),deadline)
            self._state=State.STOPPED if cleaned else State.FAILED
            return self._snapshot()

    def dispatch(self, name: str, payload, principal, *, timeout_seconds=10,cancellation=None):
        with self._exclusive():
            if self._state not in (State.READY,State.DEGRADED):
                raise FrameworkError("NOT_READY","Application is not accepting operations.")
            if type(name) is not str or name not in self._operations:
                raise FrameworkError("OPERATION_UNKNOWN","Operation not registered.")
            deadline=Deadline.after(timeout_seconds,self.clock)
            token=cancellation if cancellation is not None else CancellationToken()
            if type(token) is not CancellationToken:
                raise FrameworkError("INVALID_CANCELLATION","Invalid cancellation token.")
            spec=self._operations[name]
            ctx=self._ctx(spec.dependencies,token,deadline)
            ctx.checkpoint()
            status=self._refresh_health(deadline)
            if not status["ready"] or any(self._health_status.get(d)!="healthy" for d in spec.dependencies):
                raise FrameworkError("NOT_READY","Required operation capability is unavailable.")
            request,response=self._schemas[name]
            try:
                validate_payload(request,payload)
            except ContractError as exc:
                raise FrameworkError("PAYLOAD_INVALID","Request does not match operation schema.") from exc
            try:
                allowed=spec.authorize(principal,payload) is True
            except Exception:
                allowed=False
            if not allowed:
                raise FrameworkError("ACCESS_DENIED","Operation authorization denied.")
            ctx.checkpoint()
            try:
                result=spec.handler(ctx,payload)
                ctx.checkpoint()
                validate_payload(response,result)
            except Exception as exc:
                # Handler may have side effects: do not imply failure means rollback.
                raise FrameworkError("OUTCOME_UNKNOWN","Operation result uncertain; reconcile with owning authority.") from exc
            return result
