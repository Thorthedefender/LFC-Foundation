"""Explicit test-only connected bench watch or bounded operator session.

Watch consumes only owner-approved, signed exact CI release evidence; it never
dispatches Actions or promotes production. Sessions use the same verified
committed artifact set and hold a local exclusive lease until they end.
"""
from argparse import ArgumentParser
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from subprocess import run
import fcntl
import os
import stat
import sys

from build import ROOT
from bench_preflight import probe
from lfc_foundation.ecosystem.engine import TestHostRuntime,protected_dir,write_new,sync_dir
from lfc_foundation.ecosystem.manifest import HOSTS,MAX_MANIFEST,ReleaseError
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import encode_canonical,decode_canonical
from bench_update.cache import GitHubBenchCache
from bench_update.ci_gate import ReadOnlyActions,_policy
from bench_update.connected_runtime import ConnectedBenchRuntime,connected_arguments
from bench_update.reviewed_adapter import child_trust_args
from bench_update.reports import record_safely
from bench_update.tower_source import LEGACY_SOURCE,TOWER_SOURCE,validate_source_binding,bound_release_source,SourceError
from bench_update.local_bootstrap import initialize_local,require_no_local_bootstrap
from bench_update.operator_status import read_status
from bench_update.persistent_runtime import PersistentDiagnosticRuntime,private_read
from bench_update.supervisor import BenchSupervisor
from native_bench.supervised_status import sealed_status_context,sealed_wake_context


@contextmanager
def watcher_lock(root):
    root=protected_dir(Path(root).absolute())
    fd=os.open(root/"watch-process.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            raise ReleaseError("Private watch lock required")
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ReleaseError("Another local watcher is active") from None
        yield
    finally:os.close(fd)


def exact_file(path,size,digest):
    path=Path(path).absolute()
    raw=read_artifact(path.parent,path.name,size)
    if sha256(raw).hexdigest()!=digest:raise ReleaseError("Independent trust or policy hash mismatch")
    return raw


def host_binding(cache,host_root,*,runtime=None,baseline=None,expected_baseline_sha256=None):
    """Persist the exact synthetic host identity before any store creation.

    Existing journal state without its original binding is not recoverable
    automatically; accidental replacement directories never become current.
    """
    root=protected_dir(Path(host_root).absolute())
    marker=root/"host-binding.json"
    common={"schema_version":1,"profile":"test","host":cache.host,
            "cache_root":str(cache.root.resolve()),"host_root":str(root.resolve()),
            "trusted_key_sha256":sha256(cache.key).hexdigest()}
    if (runtime is None)!=(baseline is None) or (expected_baseline_sha256 is not None and baseline is None):
        raise ReleaseError("Complete bootstrap binding required")
    expected=None
    if runtime is not None:
        runtime=Path(runtime).absolute()
        baseline=Path(baseline).absolute()
        if len({root.resolve(),cache.root.resolve(),runtime.resolve()})!=3:
            raise ReleaseError("Separate test-only host, cache and runtime roots required")
        actual=sha256(read_artifact(baseline,"manifest.json",MAX_MANIFEST)).hexdigest()
        if expected_baseline_sha256 is not None and actual!=expected_baseline_sha256:
            raise ReleaseError("Independent synthetic baseline digest mismatch")
        expected={**common,"runtime_root":str(runtime.resolve()),"bootstrap_manifest_sha256":actual}
    journal=root/"state.json"
    if not marker.exists() and not marker.is_symlink():
        releases=root/"releases"
        if expected is None or journal.exists() or journal.is_symlink() or (releases.exists() and any(releases.iterdir())):
            raise ReleaseError("Existing host binding unavailable")
        raw=encode_canonical(expected);write_new(marker,raw);sync_dir(root)
    info=marker.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
        raise ReleaseError("Private host binding required")
    raw=read_artifact(root,marker.name,4096);value=decode_canonical(raw)
    if (type(value) is not dict or set(value)!=set(common)|{"runtime_root","bootstrap_manifest_sha256"}
        or any(value.get(k)!=v for k,v in common.items()) or (expected is not None and value!=expected)):
        raise ReleaseError("Synthetic host binding mismatch")
    digest=sha256(raw).hexdigest()
    if journal.exists() or journal.is_symlink():
        # Refuse a missing/new directory even for a read-only operator session.
        original=Path(value["runtime_root"])
        try:identity=decode_canonical(private_read(original,"runtime-marker.json",2048))
        except (OSError,ValueError):raise ReleaseError("Committed runtime marker missing; manual recovery required") from None
        if (type(identity) is not dict or identity.get("host_binding_sha256")!=digest or
                identity.get("bootstrap_manifest_sha256")!=value["bootstrap_manifest_sha256"] or identity.get("profile")!="test"):
            raise ReleaseError("Committed runtime identity mismatch")
    return digest


def session_arguments(release,args,*,public_key=None,host_platform=None):
    _,candidate=connected_arguments(release)
    cmd=list(child_trust_args(candidate,public_key,host_platform));cmd.remove("--self-test")
    master=(args.owner_bind_ipv6,args.owner_inventory)
    promotion=(args.promotion_baseline,args.promotion_baseline_key,args.promotion_candidate,args.promotion_candidate_key,args.owner_candidate_inventory)
    if any(master) and (not all(master) or args.tiles):
        raise ReleaseError("Explicit Master terminal-only inventory and ULA required")
    if any(promotion) and (not all(promotion) or not all(master)):
        raise ReleaseError("Explicit isolated Level0 inputs required")
    selected=getattr(args,"selected_credential_evidence_sha256",None)
    recovery=getattr(args,"selected_recovery_evidence_sha256",None)
    if recovery is not None:
        from bench_update.generation_validation import _sha
        if not _sha(selected) or not _sha(recovery):raise ReleaseError("Independent v2 and v3 selected credential evidence required")
    prepare=getattr(args,"prepare_selected_training",False)
    browser=getattr(args,"onsite_browser",False)
    private_browser=getattr(args,"private_browser",False)
    selected_tiles=getattr(args,"selected_tiles",False)
    if selected_tiles and prepare:raise ReleaseError("Prepare selected training in local terminal first")
    if browser and private_browser:raise ReleaseError("Choose one selected browser binding")
    if (prepare or browser or private_browser or selected_tiles) and not selected:raise ReleaseError("Selected credential evidence required for preparation")
    if selected and (any(master) or any(promotion) or args.tiles):
        raise ReleaseError("Selected account session is separate from paired tiles and Master")
    if not all(master) and not selected:
        i=cmd.index("--owner-service");del cmd[i:i+2]
    cmd.extend(("--bind",args.bind,"--output",str(args.output),"--lifetime",str(args.lifetime)))
    for client in args.client:cmd.extend(("--client",client))
    if args.tiles:cmd.append("--tiles")
    if all(master):cmd.extend(("--owner-bind-ipv6",master[0],"--owner-inventory",str(master[1])))
    if all(promotion):
        for name,value in zip(("--promotion-baseline","--promotion-baseline-key","--promotion-candidate","--promotion-candidate-key","--owner-candidate-inventory"),promotion):
            cmd.extend((name,str(value)))
    return cmd


def supervised_status_enabled(cmd):
    return "--owner-bind-ipv6" in cmd and cmd[cmd.index("--cohort")+1]in ("round2-level0","round2-attendance","round2-wake","round2-department","round2-role","round3-pairing","round3-reviewed-pairing")


def supervised_wake_enabled(cmd):
    return "--owner-bind-ipv6" in cmd and cmd[cmd.index("--cohort")+1] in ("round2-wake","round2-department","round2-role","round3-pairing","round3-reviewed-pairing")


def select_diagnostic_runtime(diagnostic,cache,host_root,baseline,evidence_sha=None,recovery_evidence_sha=None):
    """Exact same host-only selection used by watch and local regression."""
    digest,baseline_args=connected_arguments(baseline)
    if digest!=diagnostic.bootstrap_digest:
        raise ReleaseError("Bound synthetic baseline changed")
    if recovery_evidence_sha is not None:
        from bench_update.generation_validation import _sha
        if (not _sha(recovery_evidence_sha) or not _sha(evidence_sha) or diagnostic.fresh
                or baseline_args[1] not in ("round2-role","round3-reviewed-pairing")):
            raise ReleaseError("Recovery watcher requires independent v2 and v3 evidence and existing TEST baseline")
    if baseline_args[1]=="round2-department":
        from bench_update.generation_runtime import GenerationDiagnosticRuntime
        return GenerationDiagnosticRuntime(diagnostic,cache,host_root,evidence_sha,clock=cache.clock)
    if baseline_args[1] in ("round2-role","round3-reviewed-pairing"):
        from bench_update.credential_generation_runtime import CredentialGenerationRuntime,is_credential_release
        from bench_update.credential_generation_validation import _source_kind
        from bench_update.operator_status import _ExistingJournal
        original=cache._verified(baseline,known_good=True)
        try:_source_kind(baseline,original);credential_source=True
        except (ValueError,ReleaseError):credential_source=False
        if credential_source:
            journal_path=Path(host_root)/"state.json"
            if not journal_path.exists() and not journal_path.is_symlink():
                if evidence_sha is not None:raise ReleaseError("Credential generation requires an existing committed source")
                return diagnostic
            if evidence_sha is not None:
                selected=CredentialGenerationRuntime(diagnostic,cache,host_root,evidence_sha,clock=cache.clock)
                if recovery_evidence_sha is not None:
                    from bench_update.recovery_generation_runtime import RecoveryGenerationRuntime
                    return RecoveryGenerationRuntime(selected,recovery_evidence_sha,clock=cache.clock)
                return selected
            journal=_ExistingJournal(host_root,cache.key,cache.host,cache.clock)
            state=journal.state()
            if state["current"] is not None:
                _,current=journal._existing(state["current"])
                if is_credential_release(current):
                    raise ReleaseError("Committed credential generation requires independent evidence")
    if evidence_sha is not None or recovery_evidence_sha is not None:
        raise ReleaseError("Generation review requires an exact supported source baseline")
    return diagnostic


def _recovery_watch_inputs(args):
    # An extra generation proof is never a bootstrap command. Refuse before
    # GitHubBenchCache, watcher lock, host binding or runtime creation.
    if getattr(args,"command",None)!="watch" or getattr(args,"recovery_generation_evidence_sha256",None) is None:
        return
    from bench_update.generation_validation import _sha
    from bench_update.operator_status import _root,_private
    if not _sha(args.recovery_generation_evidence_sha256) or not _sha(getattr(args,"migration_evidence_sha256",None)):
        raise ReleaseError("Independent v2 and v3 generation evidence required")
    try:
        host=_root(args.host_root);_root(args.cache);_root(args.runtime)
        _private(host/"state.json",stat.S_ISREG)
        _private(host/"host-binding.json",stat.S_ISREG)
    except (OSError,ValueError,ReleaseError) as exc:
        raise ReleaseError("Recovery watcher requires existing private TEST roots and journal") from None


def execute(args):
    source_id=getattr(args,"release_source",LEGACY_SOURCE)
    validate_source_binding(source_id,args.host_platform,args.cache,args.host_root,getattr(args,"runtime",None),args.command)
    if probe(Path.cwd())["candidate_host_platform"]!=args.host_platform:
        raise ReleaseError("Actual benchmark architecture/ABI mismatch")
    key=exact_file(args.trusted_key,32,args.trusted_key_sha256)
    if len(key)!=32:raise ReleaseError("Independent test public key required")
    require_no_local_bootstrap(args.host_root)
    _recovery_watch_inputs(args)
    if args.command=="status":
        try:result=read_status(args.host_root,args.cache,key,args.host_platform)
        except (TypeError,RuntimeError):raise ReleaseError("Invalid existing status input") from None
        print(encode_canonical(result).decode(),flush=True)
        return 0
    if args.command=="generation-status":
        from bench_update.generation_status import generation_status
        try:result=generation_status(args.host_root,args.cache,key,args.host_platform,
                                     getattr(args,"migration_evidence_sha256",None),
                                     recovery_evidence_sha256=getattr(args,"recovery_generation_evidence_sha256",None),
                                     include_store_inventory=args.include_store_inventory)
        except (TypeError,RuntimeError):raise ReleaseError("Generation inspection denied") from None
        print(encode_canonical(result).decode(),flush=True)
        return 0
    if args.command=="credential-generation-verify":
        from bench_update.credential_generation_validation import status
        try:result=status(args.host_root,args.cache,key,args.host_platform,args.candidate,args.expected_generation_evidence_sha256)
        except Exception:raise ReleaseError("Exact inert credential generation verification denied") from None
        print(encode_canonical(result).decode(),flush=True)
        return 0
    if args.command in ("credential-migration-preview","credential-migration-stage"):
        from bench_update.credential_migration_preview import preview
        try:
            result=preview(args.host_root,args.cache,key,args.host_platform,args.candidate,
                           args.expected_current_manifest_sha256,args.expected_candidate_manifest_sha256,
                           expected_source_state=getattr(args,"expected_source_state_sha256",None))
        except Exception:raise ReleaseError("Local credential schema migration rehearsal denied") from None
        print(encode_canonical(result).decode(),flush=True)
        return 0
    if args.command == "reg-migration-preview":
        from bench_update.reg_migration_preview import preview
        try:
            result=preview(args.host_root,args.cache,key,args.host_platform,args.candidate,
                           args.expected_current_manifest_sha256,args.expected_candidate_manifest_sha256)
        except Exception:raise ReleaseError("Local Registration migration rehearsal denied") from None
        print(encode_canonical(result).decode(),flush=True)
        return 0
    if args.command in ("migration-preview","migration-stage"):
        from bench_update.migration_preview import preview
        try:
            result=preview(args.host_root,args.cache,key,args.host_platform,args.candidate,
                           args.expected_current_manifest_sha256,args.expected_candidate_manifest_sha256,
                           expected_source_state=getattr(args,"expected_source_state_sha256",None))
        except Exception:raise ReleaseError("Local migration rehearsal denied") from None
        print(encode_canonical(result).decode(),flush=True)
        return 0
    if args.command in ("recovery-cache-preview","recovery-cache-stage","recovery-cache-verify","recovery-owner-successor-preview","recovery-owner38-preview"):
        # Only an existing TEST host may use the approved-channel recovery
        # delivery entrypoint. No fresh cache/host/DB initialization.
        from bench_update.operator_status import _root,_private
        from bench_update.recovery_candidate_delivery import preview_cached,stage_cached,verify_cached
        from contextlib import redirect_stdout
        from io import StringIO
        root=_root(args.host_root);cache_root=_root(args.cache);_root(cache_root/"releases")
        _private(root/"state.json",stat.S_ISREG);_private(root/"host-binding.json",stat.S_ISREG)
        p256=exact_file(args.trusted_native_p256_key,65,args.trusted_native_p256_key_sha256)
        policy=exact_file(args.ci_policy,MAX_MANIFEST,args.ci_policy_sha256)
        _policy(policy)
        cache=GitHubBenchCache(cache_root,bound_release_source(source_id),key,args.host_platform)
        host_binding(cache,root)
        inputs=(root,cache,args.expected_current_manifest_sha256,args.credential_anchor_evidence_sha256,args.expected_candidate_manifest_sha256)
        trust=dict(p256=p256,p256_sha=args.trusted_native_p256_key_sha256,policy=policy,policy_sha=args.ci_policy_sha256,reader=ReadOnlyActions())
        # Preserve a single canonical redacted operator response rather than
        # allowing internal artifact verification progress to pollute JSON.
        with redirect_stdout(StringIO()):
            if args.command=="recovery-cache-preview":result=preview_cached(*inputs,**trust)
            elif args.command=="recovery-cache-stage":
                result=stage_cached(*inputs,args.expected_source_continuity_sha256,
                                    **trust,confirm_test_generation=args.confirm_test_generation)
            elif args.command=="recovery-cache-verify":result=verify_cached(*inputs,args.expected_generation_evidence_sha256,**trust)
            else:
                if args.command=="recovery-owner38-preview":
                    from bench_update.recovery_owner38_preview import preview_cached as preview_owner
                else:
                    from bench_update.recovery_owner_successor_preview import preview_cached as preview_owner
                result=preview_owner(root,cache,args.expected_current_manifest_sha256,args.credential_anchor_evidence_sha256,
                                     args.recovery_generation_evidence_sha256,args.expected_candidate_manifest_sha256,**trust)
        print(encode_canonical(result).decode(),flush=True)
        return 0
    cache=GitHubBenchCache(args.cache,bound_release_source(source_id),key,args.host_platform)
    if args.command=="bootstrap-local":
        result,status=initialize_local(cache,args.baseline,args.expected_manifest_sha256,
            args.trusted_key_sha256,args.host_root,args.runtime,args.cert,args.key)
        # Only the existing redacted host status projection is returned.
        print(encode_canonical({"result":result,"status":status}).decode(),flush=True)
        return 0 if result=="activated" else 2
    if args.command in ("wake-plan","request-check"):
        host_binding(cache,args.host_root)
        supervisor=BenchSupervisor(cache,b"",None,args.host_root,TestHostRuntime(),None,None)
        result=supervisor.wake_plan() if args.command=="wake-plan" else supervisor.request_check(args.request_id,args.expected_manifest_sha256)
        print(encode_canonical(result).decode(),flush=True)
        return 0
    if args.command=="session":
        # State verification only; the real runtime is owned by the watcher.
        binding=host_binding(cache,args.host_root)
        supervisor=BenchSupervisor(cache,b"",None,args.host_root,TestHostRuntime(),None,None)
        with supervisor.session_release(inherit_lock=True) as (release,lease_fd):
            require_no_local_bootstrap(args.host_root)
            cmd=[sys.executable,"-E",str(ROOT/"scripts/account_bench.py"),*session_arguments(release,args,public_key=key,host_platform=args.host_platform)]
            if getattr(args,"selected_credential_evidence_sha256",None) is not None:
                recovery=getattr(args,"selected_recovery_evidence_sha256",None)
                if recovery is not None:
                    from native_bench.selected_recovery_credentials import sealed_recovery_credentials
                    context=sealed_recovery_credentials(args.host_root,args.cache,key,args.host_platform,binding,release,
                        args.selected_credential_evidence_sha256,recovery,lease_fd)
                    flag="--selected-recovery-context-fd"
                else:
                    from native_bench.selected_credentials import sealed_selected_credentials
                    context=sealed_selected_credentials(args.host_root,args.cache,key,args.host_platform,binding,release,
                        args.selected_credential_evidence_sha256,lease_fd)
                    flag="--selected-context-fd"
                with context as selected_fd:
                    selected_cmd=[*cmd,flag,str(selected_fd)]
                    if args.prepare_selected_training:selected_cmd.append("--prepare-selected-training")
                    if args.onsite_browser:selected_cmd.append("--onsite-browser")
                    if args.private_browser:selected_cmd.append("--private-browser")
                    if args.selected_tiles:selected_cmd.append("--selected-tiles")
                    return run(selected_cmd,cwd=ROOT,pass_fds=(lease_fd,selected_fd),check=False).returncode
            if supervised_status_enabled(cmd):
                with sealed_status_context(args.host_root,key,args.host_platform,binding,release,lease_fd) as fd:
                    status_cmd=[*cmd,"--supervisor-status-fd",str(fd)]
                    if supervised_wake_enabled(cmd):
                        with sealed_wake_context(args.host_root,key,args.host_platform,binding,release,lease_fd) as wake_fd:
                            return run([*status_cmd,"--supervisor-wake-fd",str(wake_fd)],cwd=ROOT,pass_fds=(lease_fd,fd,wake_fd),check=False).returncode
                    return run(status_cmd,cwd=ROOT,pass_fds=(lease_fd,fd),check=False).returncode
            return run(cmd,cwd=ROOT,pass_fds=(lease_fd,),check=False).returncode
    policy=exact_file(args.ci_policy,MAX_MANIFEST,args.ci_policy_sha256)
    _policy(policy) # fail closed before network reads or runtime initialization
    baseline=args.baseline.absolute()
    expected_baseline=getattr(args,"expected_baseline_manifest_sha256",None)
    cache._verified(baseline,known_good=True)
    if expected_baseline is not None:
        exact_file(baseline/"manifest.json",MAX_MANIFEST,expected_baseline)
    with watcher_lock(args.host_root):
        require_no_local_bootstrap(args.host_root)
        binding=host_binding(cache,args.host_root,runtime=args.runtime,baseline=baseline,
                             expected_baseline_sha256=expected_baseline)
        state_file=args.host_root/"state.json"
        release_root=args.host_root/"releases"
        # A missing journal beside recorded releases is not a new install.
        existing=state_file.exists() or state_file.is_symlink()
        if not existing and (release_root.is_symlink() or
                             (release_root.exists() and any(release_root.iterdir()))):
            raise ReleaseError("Existing release journal unavailable; manual recovery required")
        diagnostic=PersistentDiagnosticRuntime(args.runtime,args.cert,args.key,baseline,binding,
                                               allow_fresh=not existing,expected_baseline_sha256=expected_baseline)
        selected=select_diagnostic_runtime(diagnostic,cache,args.host_root,baseline,
                                           getattr(args,"migration_evidence_sha256",None),
                                           getattr(args,"recovery_generation_evidence_sha256",None))
        runtime=ConnectedBenchRuntime(selected,key,args.host_platform,
            report_failure=lambda phase,release:record_safely(cache.root/"reports","connected-readiness",cache.host,phase,release))
        try:
            if diagnostic.fresh:runtime.setup_fresh(baseline)
            supervisor=BenchSupervisor(cache,policy,ReadOnlyActions(),args.host_root,runtime,args.cert,args.key)
            def report(result):print("Synthetic connected bench:",result[0],flush=True)
            if args.once:
                value=supervisor.tick();report(value)
                return 0 if value[0] in ("activated","current","rollback-verified","session-active","busy") else 2
            result=supervisor.watch(on_result=report)
            return 2 if result and result[0]=="manual-recovery-required" else 0
        finally:runtime.stop()


def main():
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--cache",required=True,type=Path);parser.add_argument("--host-root",required=True,type=Path)
    parser.add_argument("--trusted-key",required=True,type=Path);parser.add_argument("--trusted-key-sha256",required=True)
    parser.add_argument("--host-platform",required=True,choices=sorted(HOSTS))
    parser.add_argument("--release-source",choices=(LEGACY_SOURCE,TOWER_SOURCE),default=LEGACY_SOURCE)
    modes=parser.add_subparsers(dest="command",required=True)
    watch=modes.add_parser("watch",help="Local automatic approved-CI activation monitor")
    for name in ("runtime","baseline","cert","key","ci-policy"):watch.add_argument("--"+name,required=True,type=Path)
    watch.add_argument("--ci-policy-sha256",required=True);watch.add_argument("--once",action="store_true")
    watch.add_argument("--expected-baseline-manifest-sha256",help="Independently reviewed exact baseline pin.")
    watch.add_argument("--migration-evidence-sha256",help="Independently reviewed isolated TEST generation digest; retain on every restart.")
    watch.add_argument("--recovery-generation-evidence-sha256",help="Additional independent exact v3 inert-stage proof; retain original v2 migration evidence and this digest on every restart.")
    local=modes.add_parser("bootstrap-local",help="One-time offline exact signed synthetic baseline initialization (new private roots only).")
    for name in ("runtime","baseline","cert","key"):local.add_argument("--"+name,required=True,type=Path)
    local.add_argument("--expected-manifest-sha256",required=True)
    modes.add_parser("status",help="Read existing verified journal and bounded wake history; no network, recovery or activation.")
    generation=modes.add_parser("generation-status",help="Read committed TEST store identity and continuity; no live health or activation.")
    generation.add_argument("--migration-evidence-sha256")
    generation.add_argument("--recovery-generation-evidence-sha256")
    generation.add_argument("--include-store-inventory",action="store_true",help="Fixed read-only per-store integrity, migration count and snapshot size.")
    migration=modes.add_parser("migration-preview",help="Read-only exact synthetic Staff15→16 copy rehearsal; no activation.")
    migration.add_argument("--candidate",required=True,type=Path)
    migration.add_argument("--expected-current-manifest-sha256",required=True)
    migration.add_argument("--expected-candidate-manifest-sha256",required=True)
    reg_preview=modes.add_parser("reg-migration-preview",help="Read-only exact synthetic Registration12→13 copy rehearsal; no activation.")
    reg_preview.add_argument("--candidate",required=True,type=Path)
    reg_preview.add_argument("--expected-current-manifest-sha256",required=True)
    reg_preview.add_argument("--expected-candidate-manifest-sha256",required=True)
    cred_preview=modes.add_parser("credential-migration-preview",help="Copy-only reviewed Staff16→18 and optional Registration12→13 rehearsal")
    cred_preview.add_argument("--candidate",required=True,type=Path)
    cred_preview.add_argument("--expected-current-manifest-sha256",required=True)
    cred_preview.add_argument("--expected-candidate-manifest-sha256",required=True)
    cred_stage=modes.add_parser("credential-migration-stage",help="Stage reviewed exact credential-migration store copies; no activation")
    cred_stage.add_argument("--candidate",required=True,type=Path)
    cred_stage.add_argument("--expected-current-manifest-sha256",required=True)
    cred_stage.add_argument("--expected-candidate-manifest-sha256",required=True)
    cred_stage.add_argument("--expected-source-state-sha256",required=True)
    cred_stage.add_argument("--confirm-test-generation",action="store_true",required=True)
    cred_verify=modes.add_parser("credential-generation-verify",help="Verify exact inert credential generation without selection")
    cred_verify.add_argument("--candidate",required=True,type=Path)
    cred_verify.add_argument("--expected-generation-evidence-sha256",required=True)
    stage=modes.add_parser("migration-stage",help="Stage exact reviewed isolated TEST stores; never activate.")
    stage.add_argument("--candidate",required=True,type=Path)
    stage.add_argument("--expected-current-manifest-sha256",required=True)
    stage.add_argument("--expected-candidate-manifest-sha256",required=True)
    stage.add_argument("--expected-source-state-sha256",required=True)
    stage.add_argument("--confirm-test-generation",action="store_true",required=True)
    for command in ("recovery-cache-preview","recovery-cache-stage","recovery-cache-verify","recovery-owner-successor-preview","recovery-owner38-preview"):
        recovery=modes.add_parser(command,help="Fetch and verify complete approved TEST recovery candidate; never activate")
        recovery.add_argument("--trusted-native-p256-key",type=Path,required=True)
        recovery.add_argument("--trusted-native-p256-key-sha256",required=True)
        recovery.add_argument("--ci-policy",type=Path,required=True);recovery.add_argument("--ci-policy-sha256",required=True)
        recovery.add_argument("--expected-current-manifest-sha256",required=True)
        recovery.add_argument("--credential-anchor-evidence-sha256",required=True)
        recovery.add_argument("--expected-candidate-manifest-sha256",required=True)
        if command=="recovery-cache-stage":
            recovery.add_argument("--expected-source-continuity-sha256",required=True)
            recovery.add_argument("--confirm-test-generation",required=True,action="store_true")
        if command=="recovery-cache-verify":
            recovery.add_argument("--expected-generation-evidence-sha256",required=True)
        if command in ("recovery-owner-successor-preview","recovery-owner38-preview"):
            recovery.add_argument("--recovery-generation-evidence-sha256",required=True)
    modes.add_parser("wake-plan",help="Read current exact committed review for a local test-only check request.")
    wake=modes.add_parser("request-check",help="Queue an earlier normal CI check, not approval or activation.")
    wake.add_argument("--request-id",required=True);wake.add_argument("--expected-manifest-sha256",required=True)
    session=modes.add_parser("session",help="Bounded local terminal or onsite tile test session")
    session.add_argument("--bind",required=True);session.add_argument("--client",action="append",required=True)
    session.add_argument("--output",required=True,type=Path);session.add_argument("--lifetime",type=int,default=900)
    session.add_argument("--tiles",action="store_true")
    session.add_argument("--selected-credential-evidence-sha256",help="Open the exact committed TEST credential generation; separate native account mode.")
    session.add_argument("--selected-recovery-evidence-sha256",help="Additional independent current v3 recovery evidence; retain original v2 anchor evidence.")
    session.add_argument("--prepare-selected-training",action="store_true",help="Explicit local synthetic event/catalog preparation; requires selected evidence.")
    session.add_argument("--onsite-browser",action="store_true",help="Separate selected attendee browser on literal loopback only.")
    session.add_argument("--private-browser",action="store_true",help="Selected exact Website35 private-peer attendee browser.")
    session.add_argument("--selected-tiles",action="store_true",help="Selected literal-loopback status/stop tiles, after local preparation.")
    session.add_argument("--owner-bind-ipv6");session.add_argument("--owner-inventory",type=Path)
    for name in ("promotion-baseline","promotion-baseline-key","promotion-candidate","promotion-candidate-key","owner-candidate-inventory"):
        session.add_argument("--"+name,type=Path)
    try:return execute(parser.parse_args())
    except KeyboardInterrupt:return 0
    except (ReleaseError,SourceError,OSError,ValueError):
        print("Synthetic connected bench configuration or readiness denied.",file=sys.stderr)
        return 2


if __name__=="__main__":raise SystemExit(main())
