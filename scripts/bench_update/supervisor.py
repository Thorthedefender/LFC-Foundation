"""Coordinated automatic test-bench ticks and exclusive session leases."""
from contextlib import contextmanager
from pathlib import Path
from threading import Event
from time import monotonic
from hashlib import sha256
import fcntl
import os
import stat

from lfc_foundation.config import Config
from lfc_foundation.ecosystem.engine import HostUpdater,protected_dir
from lfc_foundation.ecosystem.manifest import ReleaseError,MAX_MANIFEST
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.ecosystem.transport import FixedTlsSource
from lfc_foundation.security import TlsClientPolicy
from .automatic import auto_once,recover_pending
from .cache import CHANNEL
from .reports import record_safely
from .wake_mailbox import WakeMailbox


class BenchSupervisor:
    """No activation while a connected operator session holds the session lease.

    Every tick first recovers pending local activation, then restarts an exact
    known-good committed runtime if needed, then uses the existing CI gate.
    """
    def __init__(self,cache,policy,reader,host_root,runtime,cert,key):
        self.cache,self.policy,self.reader=cache,policy,reader
        self.root=protected_dir(Path(host_root).absolute())
        self.runtime,self.cert,self.key=runtime,cert,key
        self.mailbox=WakeMailbox(self.root,clock=cache.clock)

    @contextmanager
    def lease(self,*,exclusive,inherit=False):
        fd=os.open(self.root/"connected-session.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
                raise ReleaseError("Private synthetic supervisor lock required")
            try:fcntl.flock(fd,(fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)|fcntl.LOCK_NB)
            except BlockingIOError:yield None if inherit else False;return
            yield fd if inherit else True
        finally:os.close(fd)

    def journal(self):
        # Read/recovery only; no request is ever sent to this placeholder.
        source=FixedTlsSource("https://127.0.0.1:1",CHANNEL,TlsClientPolicy())
        return HostUpdater(Config(profile="test"),self.root,source,self.cache.key,CHANNEL,
            self.cache.host,self.runtime,clock=self.cache.clock)

    def _current_review(self,journal):
        state=journal.state()
        if state["current"] is None or state["pending"] is not None or state["blocked"]:
            raise ReleaseError("Committed ready journal required.")
        directory,manifest=journal._existing(state["current"])
        return {"manifest_sha256":sha256(read_artifact(directory,"manifest.json",MAX_MANIFEST)).hexdigest(),
                "sequence":manifest["sequence"],"release_id":manifest["release_id"]}

    def _guard_bootstrap(self):
        # Lazy import: local bootstrap uses only the private exclusive lease.
        from .local_bootstrap import require_no_local_bootstrap
        require_no_local_bootstrap(self.root)

    def wake_plan(self):
        self._guard_bootstrap()
        journal=self.journal()
        with journal.locked() as locked:
            if not locked:raise ReleaseError("Bench update in progress")
            self._guard_bootstrap()
            return self._current_review(journal)

    def request_check(self,request_id,expected):
        self._guard_bootstrap()
        journal=self.journal()
        with journal.locked() as locked:
            if not locked:raise ReleaseError("Bench update in progress")
            self._guard_bootstrap()
            review=self._current_review(journal)
            if expected!=review["manifest_sha256"]:raise ReleaseError("Wake review no longer current")
            return self.mailbox.queue(request_id,expected)

    def tick(self,*,wake_only=False):
        with self.lease(exclusive=True) as acquired:
            if not acquired:return "session-active",None
            request=None
            try:
                self._guard_bootstrap()
                recovered=recover_pending(self.cache,self.root,self.runtime)
                if recovered is not None:return recovered
                journal=self.journal()
                with journal.locked() as locked:
                    if not locked:return "busy",None
                    state=journal.state()
                    if state["blocked"] or state["pending"] is not None:raise ReleaseError("Manual recovery required")
                    # Under exclusive session lease: an uncertain earlier check
                    # cannot replay; ordinary periodic policy remains fallback.
                    try:self.mailbox.abandon_processing()
                    except (OSError,ValueError,TypeError):pass
                    if state["current"] is not None:
                        current,_=journal._existing(state["current"])
                        try:request=self.mailbox.claim_current(sha256(read_artifact(current,"manifest.json",MAX_MANIFEST)).hexdigest())
                        except (OSError,ValueError,TypeError):request=None
                        if wake_only and request is None:return "wake-not-current",None
                        if not self.runtime.health(current):
                            self.runtime.activate(current)
                            if not self.runtime.health(current):raise ReleaseError("Known-good readiness failed")
                    elif wake_only:return "wake-not-current",None
            except Exception:
                record_safely(self.cache.root/"reports","host-updater",self.cache.host,"manual-recovery-required")
                return "manual-recovery-required",None
            try:result=auto_once(self.cache,self.policy,self.reader,self.root,self.runtime,self.cert,self.key)
            except (ReleaseError,OSError,ValueError):result=("activation-error",None)
            if request is not None:
                try:self.mailbox.complete(request["request_id"],result[0])
                except (OSError,ValueError,TypeError):pass
            return result

    @contextmanager
    def session_release(self,*,inherit_lock=False):
        """Read a verified immutable committed release while preventing updates or other sessions.

        A caller must keep the context open for the whole bounded test session.
        This does not itself open a LAN listener or export any credential.
        """
        with self.lease(exclusive=True,inherit=inherit_lock) as acquired:
            if acquired is None or acquired is False:raise ReleaseError("Bench update in progress")
            self._guard_bootstrap()
            journal=self.journal()
            with journal.locked() as locked:
                if not locked:raise ReleaseError("Bench update in progress")
                state=journal.state()
                if state["blocked"] or state["pending"] is not None or state["current"] is None:
                    raise ReleaseError("No committed synthetic release ready")
                current,_=journal._existing(state["current"])
            yield (current,acquired) if inherit_lock else current

    def watch(self,stop=None,*,on_result=lambda result:None):
        if stop is None:stop=Event()
        failures=0
        while not stop.is_set():
            result=self.tick()
            on_result(result)
            if result[0]=="manual-recovery-required":return result
            if result[0] in ("activated","current","rollback-verified","session-active","busy"):
                failures=0
            else:failures=min(failures+1,3)
            deadline=monotonic()+min(3600,900*(2**failures))
            while not stop.is_set() and monotonic()<deadline:
                if stop.wait(min(5,max(0,deadline-monotonic()))):return result
                try:pending=self.mailbox.pending()
                except (OSError,ValueError,TypeError):pending=None
                if pending is None:continue
                wake=self.tick(wake_only=True)
                if wake[0] in ("session-active","busy"):continue
                if wake[0] not in ("wake-not-current",):
                    on_result(wake)
                    if wake[0]=="manual-recovery-required":return wake
                # A wake does not reset or bypass the ordinary cadence.

        return None
