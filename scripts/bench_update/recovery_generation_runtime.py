"""TEST-only exact staged v3 selection using the existing durable journal."""
from pathlib import Path
from time import time
from lfc_foundation.ecosystem.engine import TestHostRuntime
from lfc_foundation.ecosystem.manifest import ReleaseError
from .credential_generation_runtime import CredentialGenerationRuntime
from .credential_migration_preview import _pins
from .generation_validation import _sha
from .recovery_generation_stage import V3_TARGET,V3_COMMITS
from .recovery_migration_preview import SOURCE
from .recovery_generation_validation import verify_pending,verify_committed,verify_successor_pending
from .recovery_owner_successor_links import exact as exact_owner_successor,exact37,publish
from .recovery_owner38_links import exact38,publish38
from .persistent_runtime import PersistentDiagnosticRuntime,private_read
from hashlib import sha256


def _exact(manifest,pins,commits=None):
    try:
        _pins(manifest,pins)
        rows={r["id"]:r["source_commit"] for r in manifest["artifacts"]}
        return set(rows)==set(pins) and (commits is None or rows==commits)
    except (KeyError,TypeError,ValueError,ReleaseError):return False


class RecoveryGenerationRuntime(TestHostRuntime):
    """Exact current37 -> reviewed v3 -> Owner37 -> explicit Owner38 continuation.

    No private browser/native recovery relay is mounted here. Health checks
    use owning provider diagnostics, same connected readiness gate and journal.
    Original v2 remains frozen and original v3 remains the continuation anchor.
    Further updates need a separately reviewed successor; no generic chaining.
    """
    def __init__(self,previous,evidence_sha256,*,clock=time):
        if not isinstance(previous,CredentialGenerationRuntime) or not _sha(evidence_sha256):
            raise ReleaseError("Exact v2 runtime and reviewed v3 evidence required")
        self.previous=previous
        self.root,self.cache,self.key,self.host=previous.root,previous.cache,previous.key,previous.host
        self.anchor,self.evidence,self.clock=previous.evidence_sha256,evidence_sha256,clock
        self.active=None;self.active_release=None

    @property
    def last_readiness_failure(self):return getattr(self.active,"last_readiness_failure",None)

    def setup_fresh(self,release):
        raise ReleaseError("Recovery generation requires the existing committed v2 source")

    def _proof(self,release):
        journal=self.previous._journal();state=journal.state()
        if state["blocked"] or state["current"] is None:raise ReleaseError("Existing TEST journal required")
        current,manifest=journal._existing(state["current"]);release=Path(release).absolute()
        args=(self.root,self.cache,self.key,self.host,release,self.anchor,self.evidence)
        if current==release:
            if _exact(manifest,SOURCE):return None
            if _exact(manifest,V3_TARGET,V3_COMMITS) or exact_owner_successor(manifest):return verify_committed(*args,clock=self.clock)
            raise ReleaseError("Unreviewed current recovery cohort")
        pending=state["pending"]
        if pending is None or pending["previous"]!=state["current"]:
            raise ReleaseError("Exact current and pending recovery target required")
        target,data=journal._existing(pending["candidate"])
        if target!=release:raise ReleaseError("Exact signed recovery candidate required")
        if (_exact(manifest,V3_TARGET,V3_COMMITS) and exact37(data)) or (exact37(manifest) and exact38(data)):
            return verify_successor_pending(*args,clock=self.clock)
        if not _exact(manifest,SOURCE) or not _exact(data,V3_TARGET,V3_COMMITS):
            raise ReleaseError("Unreviewed recovery successor")
        return verify_pending(*args,clock=self.clock)

    def activate(self,release):
        self.stop()
        journal=self.previous._journal();state=journal.state();pending=state["pending"]
        if pending is not None:
            target,data=journal._existing(pending["candidate"])
            if target==Path(release).absolute() and exact_owner_successor(data):
                current,manifest=journal._existing(state["current"])
                if not ((_exact(manifest,V3_TARGET,V3_COMMITS) and exact37(data)) or (exact37(manifest) and exact38(data))):
                    raise ReleaseError("Exact reviewed predecessor required")
                proof=verify_committed(self.root,self.cache,self.key,self.host,current,self.anchor,self.evidence,clock=self.clock)
                binding=sha256(private_read(self.root,"host-binding.json",4096)).hexdigest()
                link=publish38 if exact38(data) else publish
                link(self.root,journal,current,target,proof,self.anchor,self.evidence,binding)
        proof=self._proof(release)
        if proof is None:self.active=self.previous
        else:
            original=self.previous.original
            self.active=PersistentDiagnosticRuntime(proof["generation"],original.cert,original.key,
                                                    proof["anchor_release"],original.host_binding,allow_fresh=False)
            if self.active.fresh:raise ReleaseError("Never initialize missing staged recovery generation")
        self.active_release=Path(release).absolute()
        try:self.active.activate(release)
        except BaseException:
            self.stop();raise

    def health(self,release):
        if release is None:return self.active is None and self.previous.health(None)
        if self.active is None or Path(release).absolute()!=self.active_release:return False
        try:
            proof=self._proof(release)
            if proof is None:
                return self.active is self.previous and self.previous.health(release)
            return self.active is not self.previous and self.active.root==proof["generation"] and self.active.health(release)
        except (OSError,ValueError,RuntimeError,ReleaseError):return False

    def prepare(self,current):
        if not self.health(current):raise ReleaseError("Committed recovery diagnostic required")
        proof=self._proof(current)
        if proof is not None and (not proof["committed"] or proof["pending"]):
            raise ReleaseError("Cannot back up uncommitted recovery generation")
        # Persistent preparation creates a fresh authenticated snapshot under
        # the selected generation's own backup key, not the retained v2 key.
        return self.active.prepare(current)

    def continuity(self,expected):
        if self.active is None:return False
        proof=self._proof(self.active_release)
        if proof is None:return self.previous.continuity(expected)
        if self.active is self.previous or self.active.root!=proof["generation"]:return False
        if proof["committed"]:return self.active.continuity(expected)
        if proof.get("same_generation"):return proof["pending_source_continuity"]==expected and self.active.continuity(expected)
        return proof["pending"] and proof["source_continuity"]==expected

    def stop(self):
        active=self.active;self.active=None;self.active_release=None
        if active is not None:active.stop()
        if active is not self.previous:self.previous.stop()
