"""Journal-selected TEST-only diagnostic generation adapter.

The existing HostUpdater journal remains the sole durable selection authority.
The operator's independently reviewed evidence digest is a prerequisite, not
a mutable active-generation pointer. An exact artifact-identical successor
may use an immutable journal-bound link to the committed generation. Before commit, the candidate may run
only in its isolated staged stores under the normal supervisor locks.
"""
from pathlib import Path
from time import time

from lfc_foundation.ecosystem.engine import TestHostRuntime
from lfc_foundation.ecosystem.manifest import ReleaseError
from .connected_runtime import connected_arguments
from .generation_validation import (
    _sha, verify_inert_generation, verify_committed_generation,
)
from .operator_status import _ExistingJournal, _binding, _root
from .persistent_runtime import PersistentDiagnosticRuntime


class GenerationDiagnosticRuntime(TestHostRuntime):
    """Narrow reviewed department→role transition; no source migration.

    All methods except setup/stop are invoked by the existing supervisor
    under its exclusive session and updater locks. An unsupported later
    release fails closed rather than switching back to the old stores.
    """

    def __init__(self, original, cache, host_root, evidence_sha256=None, *, clock=time):
        if (not isinstance(original,PersistentDiagnosticRuntime)
                or (evidence_sha256 is not None and not _sha(evidence_sha256))):
            raise ReleaseError("Exact TEST generation review input required")
        self.original=original
        self.root=_root(host_root)
        self.cache=_root(cache.root)
        self.key,self.host,self.clock=cache.key,cache.host,clock
        self.evidence_sha256=evidence_sha256
        self.active=None
        self.active_release=None
        self.pending_generation=False
        self.pending_link=None

    @property
    def last_readiness_failure(self):
        return getattr(self.active,"last_readiness_failure",None)

    def _journal(self):
        _binding(self.root,self.cache,self.key,self.host)
        return _ExistingJournal(self.root,self.key,self.host,self.clock)

    def setup_fresh(self,release):
        self.original.setup_fresh(release)

    def _route(self,release):
        """Use only an exact installed journal member, never a caller path."""
        journal=self._journal()
        state=journal.state()
        if state["blocked"]:
            raise ReleaseError("Committed TEST journal required")
        if state["current"] is None:
            pending=state["pending"]
            if pending is None or pending["previous"] is not None:
                raise ReleaseError("No initial pending TEST release")
            target,_=journal._existing(pending["candidate"])
            digest,args=connected_arguments(target)
            if (Path(release).absolute()!=target or args[1]!="round2-department"
                    or digest!=self.original.bootstrap_digest):
                raise ReleaseError("Exact original department bootstrap required")
            return self.original,False,None
        current,_=journal._existing(state["current"])
        _,current_args=connected_arguments(current)
        candidate=Path(release).absolute()
        pending=state["pending"]
        if candidate==current:
            if current_args[1]!="round2-role":
                return self.original,False,None
            if self.evidence_sha256 is None:
                raise ReleaseError("Committed generation requires reviewed evidence")
            proof=verify_committed_generation(self.root,self.cache,self.key,self.host,current,
                                              self.evidence_sha256,clock=self.clock)
            return self._open(proof),False,None
        if pending is None or pending["previous"]!=state["current"]:
            raise ReleaseError("No exact pending TEST release")
        target,_=journal._existing(pending["candidate"])
        if candidate!=target:
            raise ReleaseError("Candidate is not the journaled TEST release")
        _,args=connected_arguments(target)
        if current_args[1]=="round2-role":
            if args[1]!="round2-role" or self.evidence_sha256 is None:
                raise ReleaseError("Further generation transition not reviewed")
            from .generation_links import publish_link
            proof=verify_committed_generation(self.root,self.cache,self.key,self.host,current,
                                               self.evidence_sha256,clock=self.clock)
            linked=publish_link(self.root,journal,current,target,proof,self.evidence_sha256,
                                self.original.host_binding)
            return self._open(proof),False,linked
        if args[1]!="round2-role":
            return self.original,False,None
        if current_args[1]!="round2-department" or self.evidence_sha256 is None:
            raise ReleaseError("Explicit reviewed isolated generation required")
        proof=verify_inert_generation(self.root,self.cache,self.key,self.host,target,
                                      self.evidence_sha256,clock=self.clock)
        if not proof["pending"]:
            raise ReleaseError("Generation is not the journaled pending candidate")
        return self._open(proof),True,None

    def _open(self,proof):
        runtime=PersistentDiagnosticRuntime(proof["generation"],self.original.cert,
                                            self.original.key,proof["anchor_release"],self.original.host_binding,allow_fresh=False)
        if runtime.fresh:
            raise ReleaseError("Never initialize missing generation stores")
        return runtime

    def activate(self,release):
        self.stop()
        runtime,pending,linked=self._route(release)
        self.active=runtime
        self.active_release=Path(release).absolute()
        self.pending_generation=pending
        self.pending_link=linked
        try:runtime.activate(release)
        except BaseException:
            self.stop()
            raise

    def health(self,release):
        if release is None:
            return self.active is None and self.original.health(None)
        if self.active is None or Path(release).absolute()!=self.active_release:
            return False
        try:
            journal=self._journal()
            state=journal.state()
            if state["blocked"]:return False
            if state["current"] is not None and self.active_release==journal._dir(state["current"]):
                # Once committed, the in-memory pending flag is no authority.
                # Reverify committed generation evidence/chain on every
                # ordinary health tick, not just restart/next activation.
                current,_=journal._existing(state["current"])
                _,args=connected_arguments(current)
                if args[1]=="round2-role":
                    if self.evidence_sha256 is None:return False
                    proof=verify_committed_generation(self.root,self.cache,self.key,self.host,current,
                                                     self.evidence_sha256,clock=self.clock)
                    if proof["generation"]!=self.active.root:return False
                self.pending_generation=False
                self.pending_link=None
            elif (state["pending"] is None
                  or self.active_release!=journal._dir(state["pending"]["candidate"])):
                return False
            return self.active.health(release)
        except (OSError,ValueError,ReleaseError):
            return False

    def prepare(self,current):
        if not self.health(current) or self.pending_generation or self.pending_link is not None:
            raise ReleaseError("Committed TEST runtime required for backup")
        if current is None:
            return self.original.prepare(None)
        if self.active is None:
            raise ReleaseError("Committed TEST runtime required for backup")
        return self.active.prepare(current)

    def continuity(self,expected):
        if self.active is None:
            journal=self._journal()
            state=journal.state()
            return (state["current"] is None and state["pending"] is not None
                    and self.original.continuity(expected))
        if self.pending_link is not None:
            from .generation_links import resolve_anchor
            journal=self._journal();state=journal.state();pending=state["pending"]
            if (state["blocked"] or pending is None or pending["previous"]!=state["current"]
                    or pending["continuity"]!=expected
                    or self.active_release!=journal._dir(pending["candidate"])):
                return False
            current,_=journal._existing(state["current"])
            proof=verify_committed_generation(self.root,self.cache,self.key,self.host,current,
                                               self.evidence_sha256,clock=self.clock)
            linked=resolve_anchor(self.root,journal,self.active_release,self.evidence_sha256,
                                  self.original.host_binding)
            return (linked==self.pending_link and linked["links"][0][2]==expected
                    and proof["generation"]==self.active.root
                    and proof["selected_continuity"]==expected and self.active.continuity(expected))
        if not self.pending_generation:
            return self.active.continuity(expected)
        # Verify both complete unchanged source and staged target images AFTER
        # actual candidate health, while the journal still points at previous.
        proof=verify_inert_generation(self.root,self.cache,self.key,self.host,
                                      self.active_release,self.evidence_sha256,clock=self.clock)
        return (proof["pending"] and proof["generation"]==self.active.root
                and proof["source_continuity"]==expected)

    def stop(self):
        runtime=self.active
        self.active=None
        self.active_release=None
        self.pending_generation=False
        self.pending_link=None
        if runtime is not None:runtime.stop()
        if runtime is not self.original:self.original.stop()
