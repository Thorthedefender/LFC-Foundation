"""Owner-local TEST evidence preview and explicitly reviewed signature, never publish."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
import os
import re
import stat

from lfc_foundation.ecosystem.engine import write_new, sync_dir
from lfc_foundation.ecosystem.manifest import (MAX_MANIFEST, HOSTS, ReleaseError, verify_release,
    verify_compatibility, verify_artifacts)
from lfc_foundation.ecosystem.compatibility import verify_service_runtime_pins
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import encode_canonical
from .atomic_publish import publish_no_replace
from .cache import CHANNEL
from .ci_gate import DOMAIN, validate_ci_metadata
from .connected_runtime import connected_arguments

HEX = re.compile(r"[a-f0-9]{64}")
SOURCE = Path(__file__).resolve().parents[2]
ATTESTATION = "owner-attested-review-of-exact-original-manifest-job-output"


def digest(raw):
    return sha256(raw).hexdigest()


def _match(raw, expected):
    if type(expected) is not str or not HEX.fullmatch(expected) or digest(raw) != expected:
        raise ReleaseError("Independent exact digest review required")


def _canonical(path):
    try:
        path = Path(path).absolute()
        if path.resolve(strict=True) != path:
            raise ReleaseError("Canonical local path required")
        return path
    except (OSError, RuntimeError, TypeError) as exc:
        raise ReleaseError("Canonical local path unavailable") from None


def read_local(path, limit):
    path = _canonical(path)
    return read_artifact(path.parent, path.name, limit)


def verify_candidate(candidate, host, public, public_sha, policy, policy_sha, manifest_sha,
                     attested_manifest, attested, clock=time):
    if attested is not True or attested_manifest != manifest_sha:
        raise ReleaseError("Owner must independently inspect exact manifest job output")
    if host not in HOSTS or type(public) is not bytes or len(public) != 32:
        raise ReleaseError("Exact test host and independent public key required")
    _match(public, public_sha)
    _match(policy, policy_sha)
    path = _canonical(candidate)
    raw = read_artifact(path, "manifest.json", MAX_MANIFEST)
    _match(raw, manifest_sha)
    data = verify_release(raw, read_artifact(path, "manifest.ed25519", 64), public,
                          channel=CHANNEL, host_platform=host, clock=clock)
    verify_compatibility(read_artifact(path, "compatibility.json", MAX_MANIFEST), data)
    verify_artifacts(path, data)
    verify_service_runtime_pins(path, data)
    if connected_arguments(path)[0] != manifest_sha:
        raise ReleaseError("Exact reviewed connected manifest changed")
    return path, raw


def _review_record(host, public_sha, policy_sha, manifest_sha, evidence):
    return encode_canonical({
        "schema_version": 1, "profile": "test", "attestation": ATTESTATION,
        "host_platform": host, "manifest_sha256": manifest_sha, "policy_sha256": policy_sha,
        "trusted_key_sha256": public_sha, "evidence_sha256": digest(evidence),
    })


def _overlap(a, b):
    return a == b or a in b.parents or b in a.parents


def _output(path, forbidden):
    path = Path(path).absolute()
    parent = _canonical(path.parent)
    info = parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ReleaseError("Private owner output parent required")
    if path.exists() or path.is_symlink() or any(_overlap(path, _canonical(p)) for p in forbidden):
        raise ReleaseError("New disjoint evidence output directory required")
    return path


def _publish(path, contents):
    """Publish a complete private directory atomically, never replace an existing path.

    Linux renameat2(RENAME_NOREPLACE) is required, no unsafe rename fallback.
    """
    with TemporaryDirectory(prefix=".ci-evidence-", dir=path.parent) as tmp:
        staged = Path(tmp)
        for name, raw in contents.items():
            write_new(staged/name, raw)
        sync_dir(staged)
        publish_no_replace(staged, path)


def prepare(candidate, host, public, public_sha, policy, policy_sha, manifest_sha,
            attested_manifest, attested, runs, reader, output, *, clock=time):
    path, raw = verify_candidate(candidate, host, public, public_sha, policy, policy_sha, manifest_sha,
                                 attested_manifest, attested, clock)
    output = _output(output, (path, SOURCE))
    if type(runs) is not list:
        raise ReleaseError("Exact reviewed run list required")
    # Exact reviewed order is preserved, with no
    # silent field dropping. Shape is checked before any API access.
    evidence = encode_canonical({"schema_version":1, "manifest_sha256":manifest_sha,
                                 "policy_sha256":policy_sha, "runs":runs})
    validate_ci_metadata(policy, evidence, raw, reader)
    path, raw = verify_candidate(candidate, host, public, public_sha, policy, policy_sha, manifest_sha,
                                 attested_manifest, attested, clock)
    review = _review_record(host, public_sha, policy_sha, manifest_sha, evidence)
    _publish(output, {"ci-evidence.json":evidence, "owner-review.json":review})
    return evidence


def sign(candidate, host, public, public_sha, policy, policy_sha, manifest_sha, attested_manifest,
         attested, preview, reviewed_evidence_sha, key_path, reader, output, *, clock=time):
    path, raw = verify_candidate(candidate, host, public, public_sha, policy, policy_sha, manifest_sha,
                                 attested_manifest, attested, clock)
    preview = _canonical(preview)
    output = _output(output, (path, preview, SOURCE, key_path))
    evidence = read_artifact(preview, "ci-evidence.json", MAX_MANIFEST)
    _match(evidence, reviewed_evidence_sha)
    review = _review_record(host, public_sha, policy_sha, manifest_sha, evidence)
    if read_artifact(preview,"owner-review.json",MAX_MANIFEST) != review:
        raise ReleaseError("Reviewed exact preview differs")
    validate_ci_metadata(policy, evidence, raw, reader)
    # Reverify original signed release and preview after the live metadata call.
    verify_candidate(candidate, host, public, public_sha, policy, policy_sha, manifest_sha,
                     attested_manifest, attested, clock)
    if (read_artifact(preview,"ci-evidence.json",MAX_MANIFEST) != evidence or
            read_artifact(preview,"owner-review.json",MAX_MANIFEST) != review):
        raise ReleaseError("Reviewed preview changed")
    from .test_signing import read_test_signer
    signer = read_test_signer(key_path, public_sha, kind="ed25519", forbidden=(path, preview, output, SOURCE))
    signature = signer.sign(DOMAIN+evidence)
    # No private serialization, API writes, publication, CI dispatch or activation.
    signer.public_key().verify(signature, DOMAIN+evidence)
    _publish(output, {"ci-evidence.json":evidence, "ci-evidence.ed25519":signature})
    return digest(evidence)
