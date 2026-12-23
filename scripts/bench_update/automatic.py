"""Synthetic bench-only automatic activation; no production or Actions mutation."""
from pathlib import Path
from lfc_foundation.config import Config
from lfc_foundation.security import TlsClientPolicy
from lfc_foundation.ecosystem.transport import FixedTlsSource
from lfc_foundation.ecosystem.engine import TestHostRuntime
from lfc_foundation.ecosystem.manifest import ReleaseError
from .github_source import SourceError
from .ci_gate import read_verified_ci
from .activation import activate_cached,ReportingHostUpdater
from .cache import GitHubBenchCache,CHANNEL
from .reports import record_safely

def recover_pending(cache,host_root,runtime,cert):
    """Recover an existing local journal before any network/provenance gate."""
    root=Path(host_root).absolute()
    if not root.exists() and not root.is_symlink():return None
    # A fixed loopback source is required by the base constructor, but this
    # recovery-only path never fetches from it or performs network queries.
    source=FixedTlsSource("https://127.0.0.1:1",CHANNEL,TlsClientPolicy(ca_file=Path(cert).absolute()))
    updater=ReportingHostUpdater(Config(profile="test"),root,source,cache.key,CHANNEL,cache.host,runtime,clock=cache.clock)
    with updater.locked() as acquired:
        if not acquired:return "busy",None
        try:state=updater.state()
        except (ReleaseError,OSError,ValueError):result="manual-recovery-required"
        else:
            if state["blocked"]:result="manual-recovery-required"
            elif state["pending"] is not None:result=updater._recover(state)
            else:return None
    report=updater.report()
    record_safely(cache.root/"reports","host-updater",cache.host,result,updater.recovered_release)
    return result,report


def auto_once(cache,policy_raw,reader,host_root,runtime,cert,key):
    if type(cache) is not GitHubBenchCache or not isinstance(runtime,TestHostRuntime):
        raise ReleaseError("Explicit synthetic bench runtime required")
    recovered=recover_pending(cache,host_root,runtime,cert)
    if recovered is not None:return recovered
    # Staging alone is deliberately allowed independently of CI eligibility.
    try:status,_=cache.poll()
    except (ReleaseError,SourceError,OSError,ValueError):
        record_safely(cache.root/"reports","github-cache",cache.host,"verify-denied")
        return "stage-denied",None
    if status=="busy":
        record_safely(cache.root/"reports","github-cache",cache.host,"busy")
        return "busy",None
    try:digest=read_verified_ci(cache,policy_raw,reader)
    except (ReleaseError,SourceError,OSError,ValueError,TypeError,KeyError):
        record_safely(cache.root/"reports","github-cache",cache.host,"ci-denied")
        return "ci-denied",None
    # Existing host lock, exact stage check, anti-replay, health and rollback.
    return activate_cached(cache,digest,host_root,runtime,cert,key)
