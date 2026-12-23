"""Exact journal-selected credential generation, no original-store migration."""
from pathlib import Path
from time import time

from lfc_foundation.ecosystem.engine import TestHostRuntime
from lfc_foundation.ecosystem.manifest import ReleaseError
from .credential_generation_validation import _source_kind,verify_inert,verify_committed
from .credential_migration_preview import _pins,TARGET
from .generation_validation import _sha
from .credential_generation_links import publish_link,resolve_anchor
from .operator_status import _ExistingJournal,_binding,_root
from .persistent_runtime import PersistentDiagnosticRuntime


def is_target(manifest):
    try:_pins(manifest,TARGET)
    except (KeyError,ValueError,ReleaseError):return False
    return True


def is_credential_release(manifest):
    """Prevent a missing evidence flag from reverting to old bound schemas."""
    try:return int(next(r["version"] for r in manifest["artifacts"] if r["id"]=="staff-service").rsplit(".",1)[1])>=36
    except (StopIteration,KeyError,ValueError,TypeError):return False


def is_source(release,manifest):
    try:_source_kind(release,manifest);return True
    except (ValueError,ReleaseError):return False


class CredentialGenerationRuntime(TestHostRuntime):
    """Exact stage evidence + normal signed journal only, never a selection file.

    Once committed, the target may accept legitimate writes and backups while
    preserving the original source. Reviewed same-schema successors link to
    the selected generation; rollback retains the journal's committed runtime.
    """
    def __init__(self,original,cache,host_root,evidence_sha256,*,clock=time):
        if not isinstance(original,PersistentDiagnosticRuntime) or not _sha(evidence_sha256):
            raise ReleaseError("Exact reviewed credential generation required")
        self.original=original;self.root=_root(host_root);self.cache=_root(cache.root)
        self.key,self.host,self.clock=cache.key,cache.host,clock
        self.evidence_sha256=evidence_sha256
        self.active=None;self.active_release=None;self.pending_generation=False;self.pending_link=None

    @property
    def last_readiness_failure(self):return getattr(self.active,"last_readiness_failure",None)

    def _journal(self):
        _binding(self.root,self.cache,self.key,self.host)
        return _ExistingJournal(self.root,self.key,self.host,self.clock)

    def setup_fresh(self,release):
        raise ReleaseError("Credential generation requires an existing bound source")

    def _open(self,proof):
        runtime=PersistentDiagnosticRuntime(proof["generation"],self.original.cert,self.original.key,
                                            proof["anchor_release"],self.original.host_binding,allow_fresh=False)
        if runtime.fresh:raise ReleaseError("Never recreate missing credential generation")
        return runtime

    def _route(self,release):
        journal=self._journal();state=journal.state()
        if state["blocked"] or state["current"] is None:
            raise ReleaseError("Existing committed credential source required")
        current,manifest=journal._existing(state["current"])
        candidate=Path(release).absolute()
        if candidate==current:
            if is_source(current,manifest):
                return self.original,False,None
            proof=verify_committed(self.root,self.cache,self.key,self.host,current,self.evidence_sha256,clock=self.clock)
            return self._open(proof),False,None
        pending=state["pending"]
        if pending is None or pending["previous"]!=state["current"]:
            raise ReleaseError("Exact pending credential release required")
        target,target_manifest=journal._existing(pending["candidate"])
        if candidate!=target:
            raise ReleaseError("Candidate is not the journaled TEST release")
        if not is_source(current,manifest):
            # All new release bytes still require the normal signed reviewed
            # adapter/CI gate; the linked runtime's doctors and continuity
            # reject any schema change before commit.
            proof=verify_committed(self.root,self.cache,self.key,self.host,current,self.evidence_sha256,clock=self.clock)
            linked=publish_link(self.root,journal,current,target,proof,self.evidence_sha256,self.original.host_binding)
            return self._open(proof),False,linked
        if not is_target(target_manifest):raise ReleaseError("Exact reviewed credential target only")
        proof=verify_inert(self.root,self.cache,self.key,self.host,target,self.evidence_sha256,clock=self.clock)
        if not proof["pending"]:raise ReleaseError("Credential candidate not journaled pending")
        return self._open(proof),True,None

    def activate(self,release):
        self.stop()
        active,pending,linked=self._route(release)
        self.active=active;self.active_release=Path(release).absolute();self.pending_generation=pending;self.pending_link=linked
        try:active.activate(release)
        except BaseException:
            self.stop();raise

    def health(self,release):
        if release is None:return self.active is None and self.original.health(None)
        if self.active is None or Path(release).absolute()!=self.active_release:return False
        try:
            journal=self._journal();state=journal.state()
            if state["blocked"] or state["current"] is None:return False
            current,manifest=journal._existing(state["current"])
            if self.active_release==current:
                if not is_source(current,manifest):
                    proof=verify_committed(self.root,self.cache,self.key,self.host,current,self.evidence_sha256,clock=self.clock)
                    if proof["generation"]!=self.active.root:return False
                elif self.active is not self.original:return False
                self.pending_generation=False;self.pending_link=None
            elif self.pending_link is not None:
                if state["pending"] is None or self.active_release!=journal._dir(state["pending"]["candidate"]):return False
                proof=verify_committed(self.root,self.cache,self.key,self.host,current,self.evidence_sha256,clock=self.clock)
                linked=resolve_anchor(self.root,journal,self.active_release,self.evidence_sha256,self.original.host_binding)
                if linked!=self.pending_link or proof["generation"]!=self.active.root:return False
            else:
                if not self.pending_generation or state["pending"] is None or self.active_release!=journal._dir(state["pending"]["candidate"]):
                    return False
                proof=verify_inert(self.root,self.cache,self.key,self.host,self.active_release,self.evidence_sha256,clock=self.clock)
                if not proof["pending"] or proof["generation"]!=self.active.root:return False
            return self.active.health(release)
        except (OSError,ValueError,RuntimeError,ReleaseError):
            return False

    def prepare(self,current):
        if not self.health(current) or self.pending_generation or self.pending_link is not None or self.active is None:
            raise ReleaseError("Committed credential runtime required for backup")
        return self.active.prepare(current)

    def continuity(self,expected):
        if self.active is None:return False
        if self.pending_link is not None:
            journal=self._journal();state=journal.state();pending=state["pending"]
            if (state["blocked"] or pending is None or pending["previous"]!=state["current"]
                    or pending["continuity"]!=expected or self.active_release!=journal._dir(pending["candidate"])):
                return False
            current,_=journal._existing(state["current"])
            proof=verify_committed(self.root,self.cache,self.key,self.host,current,self.evidence_sha256,clock=self.clock)
            linked=resolve_anchor(self.root,journal,self.active_release,self.evidence_sha256,self.original.host_binding)
            return (linked==self.pending_link and linked["links"][0][2]==expected
                    and proof["generation"]==self.active.root and proof["selected_continuity"]==expected and self.active.continuity(expected))
        if not self.pending_generation:return self.active.continuity(expected)
        proof=verify_inert(self.root,self.cache,self.key,self.host,self.active_release,self.evidence_sha256,clock=self.clock)
        return proof["pending"] and proof["generation"]==self.active.root and proof["source_continuity"]==expected

    def stop(self):
        active=self.active;self.active=None;self.active_release=None;self.pending_generation=False;self.pending_link=None
        if active is not None:active.stop()
        if active is not self.original:self.original.stop()
