"""Redacted read-only snapshot of the locally verified test update journal.

A committed release is not a live service health claim. This adapter never
activates a release, repairs a journal, fetches network data, or exports paths.
"""
from .manifest import ReleaseError

_RESULTS = frozenset({
    "not-started", "activating", "activated", "rollback-verified", "manual-recovery-required"
})


def _release(updater, name):
    if name is None:
        return None
    _, manifest = updater._existing(name)
    return {
        "sequence": manifest["sequence"],
        "release_id": manifest["release_id"],
        "components": {row["id"]: row["version"] for row in manifest["artifacts"]},
    }


def snapshot(updater):
    """Return only whitelisted values, or a fail-closed unavailable snapshot.

    The caller must hold the updater's exclusive lock; never consume an
    unlocked or cached snapshot as current. Known-good verification accepts
    an expired manifest only for already committed/staged local releases.
    """
    state = updater.state()
    result = state["last_result"]
    if result not in _RESULTS:
        raise ReleaseError("Invalid committed journal result.")
    current = _release(updater, state["current"])
    pending = _release(updater, state["pending"]["candidate"]) if state["pending"] else None
    highwater = state["highwater"]
    blocked = state["blocked"]
    if current and current["sequence"] > highwater:
        raise ReleaseError("Invalid committed sequence.")
    if pending and (pending["sequence"] != highwater or
                    pending["sequence"] <= (current["sequence"] if current else 0)):
        raise ReleaseError("Invalid pending sequence.")
    if ((pending is not None) != (result == "activating") or
            blocked != (result == "manual-recovery-required") or
            (result == "not-started" and (highwater or current)) or
            (result == "activated" and (not current or current["sequence"] != highwater))):
        raise ReleaseError("Inconsistent update journal.")
    return {
        "schema_version": 1, "profile": "test", "status": "available",
        "channel": updater.channel, "host_platform": updater.host_platform,
        "current": current, "pending": pending, "highwater": highwater,
        "blocked": blocked, "journal_result": result,
        "live_health_verified": False,
    }


def unavailable(reason):
    if reason not in ("busy", "unavailable"):
        raise ValueError("Unknown snapshot status.")
    return {
        "schema_version": 1, "profile": "test", "status": reason,
        "channel": None, "host_platform": None, "current": None,
        "pending": None, "highwater": None, "blocked": None,
        "journal_result": None, "live_health_verified": False,
    }
