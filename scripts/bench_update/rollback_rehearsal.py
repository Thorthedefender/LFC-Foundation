"""One-shot local synthetic rollback rehearsal, never a release approval."""
from hashlib import sha256
from pathlib import Path
from time import time
import os
import stat

from lfc_foundation.ecosystem.engine import TestHostRuntime, sync_dir, write_new
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST, ReleaseError, SHA
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import decode_canonical, encode_canonical
from .operator_status import _ExistingJournal, _binding, _locked, _private, _root
from .local_bootstrap import require_no_local_bootstrap
from .persistent_runtime import private_read
from .reports import record_safely, release_details

PLAN = "rollback-rehearsal.json"
CONSUMED = "rollback-rehearsal-consumed.json"
TTL = 86400


def _present(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def _armed(root):
    try:
        return _present(root / PLAN) and not _present(root / CONSUMED)
    except OSError:
        return False


def _digest(directory):
    return sha256(read_artifact(directory, "manifest.json", MAX_MANIFEST)).hexdigest()


def _require(ok):
    if not ok:
        raise ReleaseError("Exact local TEST rollback rehearsal required")


def _timestamp(clock):
    value = int(clock())
    _require(0 <= value < 2**53 - TTL)
    return value


def _read(root):
    _require(_private(root / PLAN, stat.S_ISREG).st_nlink == 1)
    raw = private_read(root, PLAN, 4096)
    row = decode_canonical(raw)
    _require(type(row) is dict and set(row) == {
        "schema_version", "profile", "binding_sha256", "previous_manifest_sha256",
        "candidate_manifest_sha256", "armed_at", "expires_at"
    } and type(row["schema_version"]) is int and row["schema_version"] == 1
        and row["profile"] == "test"
        and all(type(row[k]) is str and SHA.fullmatch(row[k])
                for k in ("binding_sha256", "previous_manifest_sha256", "candidate_manifest_sha256"))
        and row["previous_manifest_sha256"] != row["candidate_manifest_sha256"]
        and type(row["armed_at"]) is int and type(row["expires_at"]) is int
        and 0 <= row["armed_at"] < row["expires_at"] < 2**53
        and row["expires_at"] - row["armed_at"] == TTL)
    _require(row["binding_sha256"] == sha256(private_read(root, "host-binding.json", 4096)).hexdigest())
    return row, raw


def arm(root, cache, key, host, previous, candidate, *, confirm_test=False, clock=time):
    """Arm exactly once, only on an existing committed local TEST host."""
    _require(confirm_test is True and type(key) is bytes and len(key) == 32
             and type(previous) is str and SHA.fullmatch(previous)
             and type(candidate) is str and SHA.fullmatch(candidate) and previous != candidate)
    root, cache = _root(root), _root(cache)
    require_no_local_bootstrap(root)
    with _locked(root / "connected-session.lock"), _locked(root / "update.lock"):
        require_no_local_bootstrap(root)
        _binding(root, cache, key, host)
        _require(not _present(root / PLAN) and not _present(root / CONSUMED))
        _private(root / "state.json", stat.S_ISREG)
        journal = _ExistingJournal(root, key, host, clock)
        state = journal.state()
        _require(state["current"] is not None and state["pending"] is None and not state["blocked"])
        committed, _ = journal._existing(state["current"])
        _require(_digest(committed) == previous)
        now = _timestamp(clock)
        plan = {"schema_version": 1, "profile": "test",
                "binding_sha256": sha256(private_read(root, "host-binding.json", 4096)).hexdigest(),
                "previous_manifest_sha256": previous, "candidate_manifest_sha256": candidate,
                "armed_at": now, "expires_at": now + TTL}
        write_new(root / PLAN, encode_canonical(plan))
        sync_dir(root)
        return {"profile": "test", "status": "armed-one-shot", "previous_manifest_sha256": previous,
                "candidate_manifest_sha256": candidate, "expires_at": now + TTL,
                "activation_authorized": False, "deployment_authorized": False}


def status(root, cache, key, host, *, clock=time):
    """Bounded local review of one-shot evidence; journal is authoritative for rollback."""
    root, cache = _root(root), _root(cache)
    require_no_local_bootstrap(root)
    with _locked(root / "update.lock"):
        require_no_local_bootstrap(root)
        _binding(root, cache, key, host)
        _private(root / "state.json", stat.S_ISREG)
        journal = _ExistingJournal(root, key, host, clock)
        state = journal.state()
        if state["current"] is not None:journal._existing(state["current"])
        result = {"profile": "test", "status": "not-armed", "journal_last_result": state["last_result"],
                  "activation_authorized": False, "live_health_checked": False}
        if not _present(root / PLAN):
            _require(not _present(root / CONSUMED))
            return result
        row, raw = _read(root)
        now = _timestamp(clock)
        result.update({"status": "armed-one-shot" if row["armed_at"] <= now < row["expires_at"] else "expired",
                       "previous_manifest_sha256": row["previous_manifest_sha256"],
                       "candidate_manifest_sha256": row["candidate_manifest_sha256"], "expires_at": row["expires_at"]})
        if _present(root / CONSUMED):
            _require(_private(root / CONSUMED, stat.S_ISREG).st_nlink == 1)
            consumed = decode_canonical(private_read(root, CONSUMED, 4096))
            _require(type(consumed) is dict and set(consumed) == {"schema_version", "profile", "plan_sha256", "consumed_at"}
                     and type(consumed["schema_version"]) is int and consumed["schema_version"] == 1
                     and consumed["profile"] == "test" and consumed["plan_sha256"] == sha256(raw).hexdigest()
                     and type(consumed["consumed_at"]) is int and row["armed_at"] <= consumed["consumed_at"] < row["expires_at"])
            result.update({"status": "consumed", "consumed_at": consumed["consumed_at"]})
        return result


def consume(cache, root, release, previous):
    """Caller is inside the real host updater lock, after candidate health."""
    root = Path(root).absolute()
    if previous is None or not _armed(root):
        return False
    try:
        root = _root(root)
        _binding(root, _root(cache.root), cache.key, cache.host)
        row, raw = _read(root)
        now = _timestamp(cache.clock)
        if not (row["armed_at"] <= now < row["expires_at"]
                and row["previous_manifest_sha256"] == previous
                and row["candidate_manifest_sha256"] == _digest(release)):
            return False
        journal = _ExistingJournal(root, cache.key, cache.host, cache.clock)
        state = journal.state()
        pending = state["pending"]
        _require(not state["blocked"] and pending is not None and pending["previous"] == state["current"]
                 and pending["previous"] is not None)
        actual_current, _ = journal._existing(pending["previous"])
        actual_candidate, manifest = journal._existing(pending["candidate"])
        _require(actual_candidate == release and _digest(actual_current) == previous
                 and _digest(actual_candidate) == row["candidate_manifest_sha256"]
                 and state["highwater"] == manifest["sequence"])
        # Durable consumption precedes the intentional failure. A crash before
        # or after this point cannot bypass the ordinary pending-journal recovery.
        write_new(root / CONSUMED, encode_canonical({"schema_version": 1, "profile": "test",
            "plan_sha256": sha256(raw).hexdigest(), "consumed_at": now}))
        sync_dir(root)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        # Invalid, stale or unavailable optional rehearsal data is never a
        # reason to fail an otherwise eligible candidate.
        return False
    record_safely(cache.root / "reports", "connected-readiness", cache.host,
                  "test-rehearsal-health-failure", release_details(manifest))
    return True


class RehearsalRuntime(TestHostRuntime):
    """Only the normal approved host path gets the optional fault adapter."""
    def __init__(self, runtime, cache, root):
        _require(isinstance(runtime, TestHostRuntime))
        self.runtime, self.cache, self.root = runtime, cache, Path(root).absolute()
        self.previous = None

    def prepare(self, current):
        self.previous = _digest(current) if current is not None and _armed(self.root) else None
        return self.runtime.prepare(current)

    def activate(self, release):
        self.runtime.activate(release)
        if (self.previous is not None and _armed(self.root) and self.runtime.health(release)
                and consume(self.cache, self.root, release, self.previous)):
            raise ReleaseError("Explicit local TEST rollback rehearsal")

    def health(self, release):
        return self.runtime.health(release)

    def continuity(self, expected):
        return self.runtime.continuity(expected)

    def stop(self):
        return self.runtime.stop()
