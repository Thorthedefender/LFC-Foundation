"""Select existing, committed synthetic credential stores under the session lease.

This is a local process boundary, not an account credential or a LAN operation.
It never creates, migrates, restores, or falls back to an earlier database.
"""
from contextlib import contextmanager
from dataclasses import dataclass, field
from hashlib import sha256
from hmac import digest as hmac_digest
from pathlib import Path
from time import time
import fcntl
import os
import stat
import sys

from .supervised_status import _ADD, _GET, _SEALS

_PURPOSE = "selected-test-credentials-v1"
_FIELDS = {"schema_version", "purpose", "host_root", "cache_root", "key_hex",
           "host_platform", "binding_sha256", "manifest_sha256", "evidence_sha256", "lease_fd"}


@dataclass(frozen=True)
class SelectedCredentialStores:
    staff: Path
    reg: Path
    staff_wrap_key: object = field(repr=False)
    fixture_tag_key: object = field(repr=False)
    badge_signing_key: object = field(repr=False)
    _host: Path = field(repr=False)
    _lease_fd: int = field(repr=False)
    staff_artifact_sha256: str
    reg_artifact_sha256: str
    website_artifact_sha256: str
    schema_pins: tuple
    recovery_generation: bool = False

    def require_lease(self):
        _lease(self._host, self._lease_fd)


def _lease(root, fd):
    from bench_update.operator_status import _private
    if type(fd) is not int or fd < 3:
        raise ValueError("Existing session lease required")
    expected = _private(root/"connected-session.lock", stat.S_ISREG)
    actual = os.fstat(fd)
    if (actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino):
        raise ValueError("Wrong session lease")
    # The supervisor and child share the inherited open file description.
    # Do not unlock or close it here; the whole connected session retains it.
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _selected(root, cache, key, host, binding, release, evidence, lease, provider_paths=None):
    from lfc_foundation.ecosystem.manifest import HOSTS, SHA
    from lfc_foundation.security import SecretValue
    from bench_update.operator_status import _root, _binding, _locked, _ExistingJournal
    from bench_update.persistent_runtime import private_read
    from bench_update.credential_generation_validation import verify_committed
    from bench_update.reviewed_adapter import verified_projection
    from .local_staff_pin import eligible

    if (type(key) is not bytes or len(key) != 32 or host not in HOSTS
            or any(type(x) is not str or not SHA.fullmatch(x) for x in (binding, evidence))):
        raise ValueError("Independent synthetic credential trust required")
    root, cache, release = map(_root, (root, cache, release))
    _lease(root, lease)
    with _locked(root/"update.lock"):
        _binding(root, cache, key, host)
        if sha256(private_read(root, "host-binding.json", 4096)).hexdigest() != binding:
            raise ValueError("Credential host binding changed")
        journal = _ExistingJournal(root, key, host, clock=time)
        state = journal.state()
        if state["blocked"] or state["pending"] is not None or state["current"] is None:
            raise ValueError("Committed ready credential generation required")
        current, _ = journal._existing(state["current"])
        if current != release:
            raise ValueError("Selected credential release differs from current")
        proof = verify_committed(root, cache, key, host, current, evidence)
        generation = proof["generation"]
        if generation == proof["source_runtime"] or not proof["committed"] or proof["pending"]:
            raise ValueError("Selected migrated credentials required")
        manifest = proof["selected_manifest_sha256"]
        reviewed = verified_projection(current, manifest, key, host)
        if not eligible(reviewed):
            raise ValueError("Credential owner contracts are not reviewed")
        if provider_paths is not None:
            if type(provider_paths) is not dict or set(provider_paths) != {"staff", "reg", "website", "owner-service"}:
                raise ValueError("Complete selected provider context required")
            for lane, path in provider_paths.items():
                if Path(path).absolute() != current/reviewed["providers"][lane]["name"]:
                    raise ValueError("Credential provider differs from committed cohort")
        staff, reg = (_root(generation/name) for name in ("staff", "reg"))
        raw = private_read(generation, "backup-key.bin", 32)
        if len(raw) != 32:
            raise ValueError("Selected credential key unavailable")
        # HKDF-SHA256, separate domain from backup encryption and lineage HMAC.
        # The anchor evidence is immutable across compatible linked successors.
        # This is TEST-only; generation recovery must retain its existing key.
        prk = hmac_digest(bytes.fromhex(evidence), raw, "sha256")
        wrap = hmac_digest(prk, b"LFC TEST selected staff TOTP wrapping v1\x01", "sha256")
        scope_tag = hmac_digest(prk, b"LFC TEST selected training plan integrity v1\x01", "sha256")
        badge = hmac_digest(prk, b"LFC TEST selected training badge signing v1\x01", "sha256")
        return manifest, SelectedCredentialStores(staff, reg, SecretValue(wrap),
                                                 SecretValue(scope_tag), SecretValue(badge), root, lease,
                                                 reviewed["providers"]["staff"]["sha256"],
                                                 reviewed["providers"]["reg"]["sha256"],
                                                 reviewed["providers"]["website"]["sha256"],
                                                 tuple(sorted((name,row["schema_sha256"]) for name,row in proof["target_stores"].items())))


@contextmanager
def sealed_selected_credentials(root, cache, key, host, binding, release, evidence, lease_fd):
    """Parent verifies the committed selection before handing off a sealed FD."""
    from lfc_foundation.values import encode_canonical
    if sys.platform != "linux":
        raise ValueError("Linux credentials context required")
    manifest, _ = _selected(root, cache, key, host, binding, release, evidence, lease_fd)
    value = {"schema_version": 1, "purpose": _PURPOSE,
             "host_root": str(Path(root).absolute()), "cache_root": str(Path(cache).absolute()),
             "key_hex": key.hex(), "host_platform": host, "binding_sha256": binding,
             "manifest_sha256": manifest, "evidence_sha256": evidence, "lease_fd": lease_fd}
    raw = encode_canonical(value)
    fd = os.memfd_create("lfc-selected-test-credentials", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    try:
        if len(raw) > 4096 or os.write(fd, raw) != len(raw):
            raise ValueError("Invalid credential selection context")
        fcntl.fcntl(fd, _ADD, _SEALS)
        yield fd
    finally:
        os.close(fd)


def open_selected_credentials(fd, release, provider_paths):
    """Child revalidates selection and closes only the consumed context FD."""
    from lfc_foundation.values import decode_canonical
    if type(fd) is not int or fd < 3 or sys.platform != "linux":
        raise ValueError("Sealed credential selection required")
    if type(provider_paths) is not dict:
        raise ValueError("Complete selected provider context required")
    try:
        if fcntl.fcntl(fd, _GET) & _SEALS != _SEALS:
            raise ValueError("Sealed credential selection required")
        size = os.fstat(fd).st_size
        if not 1 <= size <= 4096:
            raise ValueError("Invalid credential context length")
        data = decode_canonical(os.pread(fd, size, 0))
    finally:
        os.close(fd)
    if (type(data) is not dict or set(data) != _FIELDS or type(data["schema_version"]) is not int
            or data["schema_version"] != 1 or data["purpose"] != _PURPOSE or data["lease_fd"] == fd):
        raise ValueError("Invalid credential selection context")
    manifest, stores = _selected(data["host_root"], data["cache_root"], bytes.fromhex(data["key_hex"]),
                                 data["host_platform"], data["binding_sha256"], release,
                                 data["evidence_sha256"], data["lease_fd"], provider_paths)
    if manifest != data["manifest_sha256"]:
        raise ValueError("Selected credential manifest changed")
    return stores
