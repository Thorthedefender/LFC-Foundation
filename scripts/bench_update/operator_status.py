"""Host-only, non-mutating projection of existing supervisor journal and wakes."""
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from time import time
import fcntl
import os
import re
import stat

from lfc_foundation.ecosystem.bench import SERVICES
from lfc_foundation.ecosystem.engine import HostUpdater
from lfc_foundation.ecosystem.manifest import HOSTS, ReleaseError
from lfc_foundation.ecosystem.status import snapshot
from lfc_foundation.values import decode_canonical
from .cache import CHANNEL
from .local_bootstrap import require_no_local_bootstrap
from .persistent_runtime import private_read
from .wake_mailbox import WakeMailbox

_HASH = re.compile(r"[a-f0-9]{64}")


def _private(path, kind):
    info = path.lstat()
    if not kind(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ReleaseError("Private existing status input required")
    return info


def _root(path):
    path = Path(path).absolute()
    if path.resolve(strict=True) != path:
        raise ReleaseError("Canonical existing status root required")
    _private(path, stat.S_ISDIR)
    return path


@contextmanager
def _locked(path):
    expected = _private(path, stat.S_ISREG)
    # Existing locks only; status cannot create directories or lock files.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        actual = os.fstat(fd)
        if (expected.st_dev, expected.st_ino) != (actual.st_dev, actual.st_ino):
            raise ReleaseError("Status lock changed")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


class _ExistingJournal:
    """Reuse owning journal validation without updater construction or mutation."""
    initial = staticmethod(HostUpdater.initial)
    state = HostUpdater.state
    _existing = HostUpdater._existing
    _name = staticmethod(HostUpdater._name)

    def _dir(self, name):
        return _root(HostUpdater._dir(self, name))

    def __init__(self, root, key, host, clock):
        self.root, self.releases = root, _root(root / "releases")
        self.public_key, self.host_platform = key, host
        self.channel, self.clock = CHANNEL, clock


def _binding(root, cache, key, host):
    raw = private_read(root, "host-binding.json", 4096)
    marker = decode_canonical(raw)
    expected = {
        "schema_version": 1, "profile": "test", "host": host,
        "host_root": str(root), "cache_root": str(cache),
        "trusted_key_sha256": sha256(key).hexdigest(),
    }
    if (type(marker) is not dict or set(marker) != set(expected) | {"runtime_root", "bootstrap_manifest_sha256"}
            or type(marker["schema_version"]) is not int or any(marker[k] != v for k, v in expected.items())
            or type(marker["runtime_root"]) is not str or type(marker["bootstrap_manifest_sha256"]) is not str
            or not _HASH.fullmatch(marker["bootstrap_manifest_sha256"])):
        raise ReleaseError("Synthetic status binding mismatch")
    runtime = _root(marker["runtime_root"])
    if marker["runtime_root"] != str(runtime) or any(a == b or a in b.parents or b in a.parents
            for a, b in ((runtime, root), (runtime, cache), (root, cache))):
        raise ReleaseError("Separate bound synthetic roots required")
    identity = decode_canonical(private_read(runtime, "runtime-marker.json", 2048))
    if (type(identity) is not dict or set(identity) != {"schema_version", "profile", "host_binding_sha256", "bootstrap_manifest_sha256", "schemas"}
            or type(identity.get("schema_version")) is not int or identity["schema_version"] != 1
            or identity.get("profile") != "test" or identity.get("host_binding_sha256") != sha256(raw).hexdigest()
            or identity.get("bootstrap_manifest_sha256") != marker["bootstrap_manifest_sha256"]):
        raise ReleaseError("Synthetic runtime status binding mismatch")
    schemas = identity["schemas"]
    if (type(schemas) is not dict or set(schemas) != {store for _, _, store in SERVICES.values() if store}
            or any(type(digest) is not str or not _HASH.fullmatch(digest) for digest in schemas.values())):
        raise ReleaseError("Synthetic runtime schemas marker mismatch")


def _wake_history(root, now):
    lock = root / "wake-request.lock"
    try:
        lock.lstat()
    except FileNotFoundError:
        # A pristine bound host can have no mailbox. A record without its
        # normal lock is corruption, not an invitation to reconstruct it.
        if (root / "wake-request.json").exists() or (root / "wake-request.json").is_symlink():
            raise ReleaseError("Wake history lock missing")
        return []
    with _locked(lock):
        rows = WakeMailbox.read_records(root)
        # Expiry is a projection only. Never use pending(), which expires and
        # writes; never change the durable status shown to the operator.
        return [{**row, "queued_expired": row["status"] == "queued" and now >= row["expires_at"],
                 "queued_clock_regressed": row["status"] == "queued" and now < row["queued_at"]} for row in rows]


def read_status(root, cache, key, host, *, clock=time):
    """Exact local evidence only; no live health, remote IO, recovery or writes."""
    if host not in HOSTS or type(key) is not bytes or len(key) != 32:
        raise ReleaseError("Independent exact status trust required")
    require_no_local_bootstrap(root)
    root, cache = _root(root), _root(cache)
    _root(cache / "releases")
    with _locked(root / "update.lock"):
        require_no_local_bootstrap(root)
        _private(root / "state.json", stat.S_ISREG)
        _binding(root, cache, key, host)
        value = snapshot(_ExistingJournal(root, key, host, clock))
        now = int(clock())
        wakes = _wake_history(root, now)
        require_no_local_bootstrap(root)
        return {"schema_version": 1, "profile": "test", "observed_at": now,
                "journal": value, "wake_history": wakes}
