"""One-time, explicitly reviewed local synthetic host initialization.

No GitHub read or CI claim is made. A new private host and diagnostic root are
required; any incomplete attempt requires manual inspection, never implicit retry.
Subsequent updates must use the normal supervisor's approved-CI path.
"""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import re
import stat

from lfc_foundation.config import Config
from lfc_foundation.ecosystem.engine import HostUpdater, TestHostRuntime, write_new, sync_dir
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST, ReleaseError
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import encode_canonical
from .activation import staged_mirror
from .cache import CHANNEL, GitHubBenchCache
from .connected_runtime import ConnectedBenchRuntime, connected_arguments
from .persistent_runtime import PersistentDiagnosticRuntime
from .supervisor import BenchSupervisor
from .reports import record_safely,release_details

HEX = re.compile(r"[a-f0-9]{64}")


def local_bootstrap_marker(host_root):
    """Sibling sentinel; its absence alone never constitutes release approval."""
    host=Path(host_root).absolute()
    if not host.name:
        raise ReleaseError("Explicit synthetic host root required")
    return host.with_name("."+host.name+".local-bootstrap-in-progress")


def require_no_local_bootstrap(host_root):
    """Normal watch/session/wake guard, before root mutation and under leases.

    Any sentinel object is a block, including invalid bytes, a directory or
    dangling symlink. Check canonical and lexical paths to prevent alias bypass.
    An incomplete attempt is never automatically repaired or cleaned up.
    """
    host=Path(host_root).absolute()
    try:
        canonical=host.resolve(strict=False)
    except RuntimeError:
        raise ReleaseError("Invalid synthetic host path") from None
    for path in {local_bootstrap_marker(host),local_bootstrap_marker(canonical)}:
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise ReleaseError("Incomplete local bootstrap; manual inspection required")


def _read_marker(marker):
    fd=os.open(marker,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            raise ReleaseError("Bootstrap progress marker changed")
        with os.fdopen(fd,"rb",closefd=False) as stream:
            return stream.read(8193)
    finally:
        os.close(fd)


def _new_root(path):
    path = Path(path).absolute()
    # Explicit private existing parent; reject symlinked ancestors and aliases.
    if path.parent.resolve(strict=True) != path.parent:
        raise ReleaseError("Canonical private synthetic parent required")
    parent = path.parent.stat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        raise ReleaseError("Private synthetic parent required")
    if path.exists() or path.is_symlink():
        raise ReleaseError("New synthetic root required")
    return path


def _disjoint(paths):
    for i, path in enumerate(paths):
        for other in paths[i+1:]:
            if path == other or path in other.parents or other in path.parents:
                raise ReleaseError("Separate nonoverlapping synthetic roots required")


def _snapshot(cache, baseline, approved_manifest, directory):
    """Read only signed allowed names from baseline; reverify the private copy."""
    raw = read_artifact(baseline, "manifest.json", MAX_MANIFEST)
    if sha256(raw).hexdigest() != approved_manifest:
        raise ReleaseError("Exact local manifest review mismatch")
    data = cache._verified(baseline)
    stage = directory / cache._name(data)
    stage.mkdir(mode=0o700)
    for row in data["artifacts"]:
        write_new(stage / row["name"], read_artifact(baseline, row["name"], row["size"]))
    for name, limit in (("manifest.json", MAX_MANIFEST), ("manifest.ed25519", 64),
                        ("compatibility.json", MAX_MANIFEST)):
        write_new(stage / name, raw if name == "manifest.json" else read_artifact(baseline, name, limit))
    sync_dir(stage)
    if cache._verified(stage) != data or connected_arguments(stage)[0] != approved_manifest:
        raise ReleaseError("Local snapshot is not the exact reviewed connected cohort")
    return stage, data


def initialize_local(cache, baseline, approved_manifest, trusted_key_sha256,
                     host_root, runtime_root, cert, key):
    """Commit a verified baseline once, with explicit manifest/key digest review.

    The supplied cache identity binds future normal watch; its source is never
    called and its stage is never changed by this operation. After returning,
    diagnostic children are stopped; normal watch can reopen the committed root.
    """
    from connected_bench_supervisor import host_binding, watcher_lock
    from bench_preflight import probe

    if (type(cache) is not GitHubBenchCache or type(approved_manifest) is not str
            or not HEX.fullmatch(approved_manifest) or type(trusted_key_sha256) is not str
            or not HEX.fullmatch(trusted_key_sha256) or sha256(cache.key).hexdigest() != trusted_key_sha256):
        raise ReleaseError("Exact local manifest and independent key review required")
    if probe(Path.cwd())["candidate_host_platform"] != cache.host:
        raise ReleaseError("Actual benchmark architecture/ABI mismatch")
    require_no_local_bootstrap(host_root)
    host, runtime_path = _new_root(host_root), _new_root(runtime_root)
    marker=local_bootstrap_marker(host)
    baseline = Path(baseline).absolute()
    if baseline.resolve(strict=True) != baseline:
        raise ReleaseError("Canonical local baseline required")
    _disjoint([host, runtime_path, cache.root.resolve(), baseline, marker])
    # The Tower persistent reservation permits only its fixed source/cache.
    # A detached, no-source snapshot is a disposable local mirror, not that
    # persistent cache. Keep it in private OS scratch (the isolated Tower
    # container supplies /tmp), while leaving the legacy location unchanged.
    # The existing cache guard still validates the detached path itself.
    from .tower_source import TowerReleaseSource
    scratch_parent = Path("/tmp") if type(cache.source) is TowerReleaseSource else host.parent
    with TemporaryDirectory(prefix=".local-bootstrap-", dir=scratch_parent) as temporary:
        # Detached cache is purely local, used only by the fixed TLS mirror.
        detached = GitHubBenchCache(Path(temporary)/"mirror", None, cache.key, cache.host, clock=cache.clock)
        stage, data = _snapshot(cache, baseline, approved_manifest, detached.releases)
        detached._save({"release":stage.name,"sequence":data["sequence"],"manifest_sha256":approved_manifest})
        # Publish a durable sibling sentinel *before* creating the host root.
        # A crash after any later instruction, even before host binding, must
        # remain blocked to all normal watch/session commands.
        marker_bytes=encode_canonical({"schema_version":1,"profile":"test",
            "host_root":str(host),"runtime_root":str(runtime_path),
            "manifest_sha256":approved_manifest,"trusted_key_sha256":trusted_key_sha256})
        write_new(marker,marker_bytes)
        sync_dir(marker.parent)
        # Exclusive mkdir prevents reuse; collision deliberately leaves sentinel.
        host.mkdir(mode=0o700)
        sync_dir(host.parent)
        with watcher_lock(host):
            supervisor = BenchSupervisor(cache, b"", None, host, TestHostRuntime(), cert, key)
            with supervisor.lease(exclusive=True) as acquired:
                if not acquired:
                    raise ReleaseError("Synthetic session already active")
                if {p.name for p in host.iterdir()} != {"watch-process.lock","connected-session.lock"}:
                    raise ReleaseError("Unexpected existing synthetic host data")
                runtime_path.mkdir(mode=0o700)
                sync_dir(runtime_path.parent)
                binding = host_binding(cache, host, runtime=runtime_path, baseline=stage)
                diagnostic = PersistentDiagnosticRuntime(runtime_path, cert, key, stage, binding)
                def report_outcome(result):
                    try:
                        record_safely(cache.root/"reports","host-updater",cache.host,result,release_details(data))
                    except Exception:
                        # A reporting failure must not change the durable result.
                        pass
                runtime = ConnectedBenchRuntime(diagnostic, cache.key, cache.host, clock=cache.clock,
                    report_failure=lambda phase,release:record_safely(
                        cache.root/"reports","connected-readiness",cache.host,phase,release))
                try:
                    if not diagnostic.fresh:
                        raise ReleaseError("New diagnostic runtime required")
                    runtime.setup_fresh(stage)
                    with staged_mirror(detached, approved_manifest, cert, key) as (source, manifest):
                        if manifest != data:
                            raise ReleaseError("Reviewed local baseline changed")
                        updater = HostUpdater(Config(profile="test"),host,source,cache.key,CHANNEL,cache.host,runtime,clock=cache.clock)
                        result = updater.poll_once()
                        status=updater.report()
                        if (result=="activated" and status["status"]=="available"
                                and status["current"] is not None
                                and status["current"]["sequence"]==data["sequence"]
                                and status["current"]["release_id"]==data["release_id"]
                                and status["highwater"]==data["sequence"]
                                and status["pending"] is None and not status["blocked"]
                                and status["journal_result"]=="activated"):
                            with updater.locked() as locked:
                                if not locked:
                                    raise ReleaseError("Committed bootstrap journal busy")
                                state=updater.state()
                                committed,_=updater._existing(state["current"])
                                if (state["pending"] is not None or state["blocked"] or state["last_result"]!="activated"
                                        or state["highwater"]!=data["sequence"]
                                        or sha256(read_artifact(committed,"manifest.json",MAX_MANIFEST)).hexdigest()!=approved_manifest
                                        or not runtime.health(committed)):
                                    raise ReleaseError("Exact committed bootstrap readiness unavailable")
                            complete=True
                        else:
                            complete=False
                except Exception:
                    report_outcome("activation-error")
                    raise
                finally:
                    runtime.stop()
                report_outcome(result)
                # Never clear on rollback, preflight denial, exception, collision,
                # unavailable journal, or failed diagnostic shutdown.
                if complete:
                    if _read_marker(marker)!=marker_bytes:
                        raise ReleaseError("Bootstrap progress marker changed")
                    marker.unlink()
                    sync_dir(marker.parent)
                if result=="activated" and not complete:
                    raise ReleaseError("Committed bootstrap verification incomplete; manual inspection required")
                return result,status
