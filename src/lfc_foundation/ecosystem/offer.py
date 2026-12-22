"""Inspect exact signed native lane metadata without downloading or installing.

Host/cohort platform is explicit, distinct from the native artifact platform.
The caller supplies its own locally trusted installed version/digest and
optional remembered release sequence. This is not OS signer verification.
"""
from time import time
from .manifest import (
    LANES, NATIVE, SHA, VERSION, MAX_MANIFEST, ReleaseError,
    verify_release, verify_compatibility,
)
from .transport import FixedTlsSource


def _native_version(version):
    if type(version) is not str or not VERSION.fullmatch(version):
        raise ReleaseError("Invalid installed development version.")
    return int(version.rsplit(".", 1)[1])


def inspect_native_metadata(raw, signature, public_key, compatibility, *,
                            lane, identity, platform, channel, host_platform,
                            installed_version, installed_sha256, minimum_sequence=0,
                            clock=time):
    if (type(lane) is not str or lane not in NATIVE or
            identity != NATIVE[lane][0] or platform != LANES[lane][2]):
        raise ReleaseError("Wrong native client lane.")
    installed = _native_version(installed_version)
    if (type(installed_sha256) is not str or not SHA.fullmatch(installed_sha256) or
            type(minimum_sequence) is not int or not 0 <= minimum_sequence <= 2147483647):
        raise ReleaseError("Invalid trusted installed state.")
    manifest = verify_release(raw, signature, public_key, channel=channel,
                              host_platform=host_platform, clock=clock)
    verify_compatibility(compatibility, manifest)
    if manifest["sequence"] < minimum_sequence:
        raise ReleaseError("Native release sequence downgrade.")
    row = next(row for row in manifest["artifacts"] if row["id"] == lane)
    candidate = _native_version(row["version"])
    if candidate < installed:
        raise ReleaseError("Native version downgrade.")
    if candidate == installed and row["sha256"] != installed_sha256:
        raise ReleaseError("Native same-version artifact mismatch.")
    return {
        "schema_version": 1, "profile": "test", "channel": channel,
        "status": "current" if candidate == installed else "update-available-test-only",
        "release_id": manifest["release_id"], "sequence": manifest["sequence"],
        "lane": lane, "identity": identity, "audience": row["native"]["audience"],
        "installed_version": installed_version, "offered_version": row["version"],
        "artifact_sha256": row["sha256"], "artifact_size": row["size"],
        "artifact_downloaded": False, "install_allowed": False,
        "requires_os_signature_and_identity_validation": True,
    }


def check_native_metadata(source, public_key, **context):
    """Read only three bounded metadata files from a fixed trusted HTTPS origin."""
    if type(source) is not FixedTlsSource or context.get("channel") != source.channel:
        raise ReleaseError("Explicit fixed native metadata source required.")
    raw = source.fetch("manifest.json", MAX_MANIFEST)
    signature = source.fetch("manifest.ed25519", 64)
    compatibility = source.fetch("compatibility.json", MAX_MANIFEST)
    return inspect_native_metadata(raw, signature, public_key, compatibility, **context)
