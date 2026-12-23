"""Coordinated automatic test-bench ticks and exclusive session leases."""
from contextlib import contextmanager
from pathlib import Path
from threading import Event
import fcntl
import os
import stat

from lfc_foundation.config import Config
from lfc_foundation.ecosystem.engine import HostUpdater,protected_dir
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.ecosystem.transport import FixedTlsSource
from lfc_foundation.security import TlsClientPolicy
from .automatic import auto_once,recover_pending
from .cache import CHANNEL
from .reports import record_safely


class BenchSupervisor:
    """No activation while a connected operator session holds the session lease.

    Every tick first recovers pending local activation, then restarts an exact
    known-good committed runtime if needed, then uses the existing CI gate.
    """
    def __init__(self,cache,policy,reader,host_root,runtime,cert,key):
        self.cache,self.policy,self.reader=cache,policy,reader
        self.root=protected_dir(Path(host_root).absolute())
        self.runtime,self.cert,self.key=runtime,cert,key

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

    def tick(self):
        with self.lease(exclusive=True) as acquired:
            if not acquired:return "session-active",None
            try:
                recovered=recover_pending(self.cache,self.root,self.runtime)
                if recovered is not None:return recovered
                journal=self.journal()
                with journal.locked() as locked:
                    if not locked:return "busy",None
                    state=journal.state()
                    if state["blocked"] or state["pending"] is not None:raise ReleaseError("Manual recovery required")
                    if state["current"] is not None:
                        current,_=journal._existing(state["current"])
                        if not self.runtime.health(current):
                            self.runtime.activate(current)
                            if not self.runtime.health(current):raise ReleaseError("Known-good readiness failed")
            except Exception:
                record_safely(self.cache.root/"reports","host-updater",self.cache.host,"manual-recovery-required")
                return "manual-recovery-required",None
            try:return auto_once(self.cache,self.policy,self.reader,self.root,self.runtime,self.cert,self.key)
            except (ReleaseError,OSError,ValueError):return "activation-error",None

    @contextmanager
    def session_release(self,*,inherit_lock=False):
        """Read a verified immutable committed release while preventing updates or other sessions.

        A caller must keep the context open for the whole bounded test session.
        This does not itself open a LAN listener or export any credential.
        """
        with self.lease(exclusive=True,inherit=inherit_lock) as acquired:
            if acquired is None or acquired is False:raise ReleaseError("Bench update in progress")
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
            if stop.wait(min(3600,900*(2**failures))):return result
        return None
