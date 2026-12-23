"""Exact session-bound local wake control; no network/activation capability."""
from hashlib import sha256
import fcntl
import os
import stat

from .supervised_status import _private, _read_context


def wake_control(fd, release, provider_paths):
    """Only the distinct purpose-sealed context admits the queue adapter."""
    from lfc_foundation.ecosystem.wake_server import TestWakeControl
    from lfc_foundation.ecosystem.manifest import MAX_MANIFEST, ReleaseError
    from lfc_foundation.release.artifacts import read_artifact
    from bench_update.wake_mailbox import WakeMailbox

    updater, lease, exact_hash = _read_context(fd, release, provider_paths, wake=True)
    mailbox = WakeMailbox(updater.root, clock=updater.clock)

    class SupervisedWakeControl(TestWakeControl):
        def _check_lease(self):
            info = os.fstat(lease)
            expected = _private(updater.root / "connected-session.lock", stat.S_ISREG)
            if (info.st_dev, info.st_ino) != (expected.st_dev, expected.st_ino):
                raise ReleaseError("Wake session lease changed.")
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)

        def _current(self):
            state = updater.state()
            if state["current"] is None or state["pending"] is not None or state["blocked"]:
                raise ReleaseError("Committed session required.")
            current, manifest = updater._existing(state["current"])
            digest = sha256(read_artifact(current, "manifest.json", MAX_MANIFEST)).hexdigest()
            if current.resolve() != release.resolve() or digest != exact_hash:
                raise ReleaseError("Wake session no longer current.")
            return {"manifest_sha256": digest, "sequence": manifest["sequence"],
                    "release_id": manifest["release_id"]}

        def review(self):
            self._check_lease()
            with updater.locked() as locked:
                if not locked:
                    raise ReleaseError("Wake journal busy.")
                return self._current()

        def queue(self, request_id, expected_manifest_sha256):
            self._check_lease()
            with updater.locked() as locked:
                if not locked:
                    raise ReleaseError("Wake journal busy.")
                if self._current()["manifest_sha256"] != expected_manifest_sha256:
                    raise ReleaseError("Wake review changed.")
                return mailbox.queue(request_id, expected_manifest_sha256)

    # A private host-owned ledger survives bounded account fixture processes.
    # Do not create it until the verified owner adapter is actually constructed.
    return SupervisedWakeControl(), updater.root / "owner-wake-ledger"
