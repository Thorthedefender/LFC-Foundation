"""Short SSH/onsite TEST bench commands for one private reviewed operator profile."""
from argparse import ArgumentParser
from datetime import datetime,timezone
from pathlib import Path
from subprocess import run
from uuid import uuid4
import sys,json

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(Path(__file__).resolve().parent)]
from lfc_foundation.ecosystem.engine import protected_dir
from lfc_foundation.ecosystem.manifest import ReleaseError
from bench_preflight import probe
from bench_profile import load_profile


def command(profile,mode,*,once=False,tiles=False,master=False,confirm=False,output=None,reg_review=None,credential_stage=None,credential_verify=None,selected=False,prepare_selected=False,onsite_browser=False,private_browser=False,selected_tiles=False,recovery_delivery=None,recovery_evidence=None,tower_route=False):
    """Construct only fixed typed existing supervisor commands, no shell."""
    from bench_update.tower_source import LEGACY_SOURCE,TOWER_SOURCE,TOWER_ROOT,TOWER_HOST
    source=getattr(profile,"release_source",LEGACY_SOURCE)
    if tower_route:
        if (source!=TOWER_SOURCE or profile.host_platform!=TOWER_HOST or str(profile.bench_root)!=TOWER_ROOT
                or mode not in ("status","generation-status","generation-store-status","bootstrap","watch","session")):
            raise ReleaseError("Exact dedicated Tower TEST profile/operation required")
    elif source!=LEGACY_SOURCE:
        raise ReleaseError("Tower TEST profile is not integrated into legacy supervisor commands")
    recovery_sha=getattr(profile,"recovery_sha",None)
    base=[sys.executable,"-E",str(ROOT/"scripts/connected_bench_supervisor.py"),
          "--cache",str(profile.bench_root/"cache"),"--host-root",str(profile.bench_root/"host"),
          "--trusted-key",str(profile.trusted),"--trusted-key-sha256",profile.trusted_sha,
          "--host-platform",profile.host_platform]
    if tower_route:base+=["--release-source",TOWER_SOURCE]
    if mode in ("status","generation-status","generation-store-status","wake-plan"):
        args=base+["generation-status" if mode=="generation-store-status" else mode]
        if mode=="generation-store-status":args+=["--include-store-inventory"]
        if mode in ("generation-status","generation-store-status") and profile.migration_sha:
            args+=["--migration-evidence-sha256",profile.migration_sha]
            if recovery_sha:args+=["--recovery-generation-evidence-sha256",recovery_sha]
        return args
    if mode in ("recovery-cache-preview","recovery-cache-stage","recovery-cache-verify","recovery-owner-successor-preview","recovery-owner38-preview"):
        successor=mode in ("recovery-owner-successor-preview","recovery-owner38-preview")
        if recovery_delivery is None or profile.migration_sha is None or profile.ci_policy is None or (recovery_sha is not None)!=successor:
            raise ReleaseError("Reviewed original credential profile and independent recovery target required")
        from bench_profile import _path,_sha,_pinned
        p256,p256_sha,current_sha,target_sha,continuity,confirmed=recovery_delivery
        p256=_path(str(Path(p256).absolute()));_sha(p256_sha);_sha(current_sha);_sha(target_sha)
        if len(_pinned(p256,p256_sha,65))!=65:raise ReleaseError("Exact independent companion public key required")
        args=base+[mode,"--trusted-native-p256-key",str(p256),"--trusted-native-p256-key-sha256",p256_sha,
                   "--ci-policy",str(profile.ci_policy),"--ci-policy-sha256",profile.ci_sha,
                   "--expected-current-manifest-sha256",current_sha,"--credential-anchor-evidence-sha256",profile.migration_sha,
                   "--expected-candidate-manifest-sha256",target_sha]
        if mode=="recovery-cache-stage":
            if confirmed is not True:raise ReleaseError("Explicit reviewed TEST generation confirmation required")
            args+=["--expected-source-continuity-sha256",_sha(continuity),"--confirm-test-generation"]
        elif continuity is not None or confirmed:raise ReleaseError("Read-only recovery review cannot authorize a stage")
        if successor:args+=["--recovery-generation-evidence-sha256",_sha(recovery_sha)]
        if mode=="recovery-cache-verify":args+=["--expected-generation-evidence-sha256",_sha(recovery_evidence)]
        elif recovery_evidence is not None:raise ReleaseError("Unexpected generation review evidence")
        return args
    if mode in ("reg-migration-preview","credential-migration-preview"):
        if reg_review is None or profile.migration_sha is not None:
            raise ReleaseError("Independent migration review and nonlinked profile required")
        candidate,current_sha,candidate_sha=reg_review
        return base+[mode,"--candidate",str(candidate),"--expected-current-manifest-sha256",current_sha,
                     "--expected-candidate-manifest-sha256",candidate_sha]
    if mode=="credential-migration-stage":
        if credential_stage is None or profile.migration_sha is not None:
            raise ReleaseError("Independent reviewed credential migration and nonlinked TEST profile required")
        candidate,current_sha,candidate_sha,source_sha=credential_stage
        return base+[mode,"--candidate",str(candidate),"--expected-current-manifest-sha256",current_sha,
                     "--expected-candidate-manifest-sha256",candidate_sha,"--expected-source-state-sha256",source_sha,
                     "--confirm-test-generation"]
    if mode=="credential-generation-verify":
        if credential_verify is None or profile.migration_sha is not None:
            raise ReleaseError("Exact independently reviewed inert credential generation required")
        candidate,expected=credential_verify
        return base+[mode,"--candidate",str(candidate),"--expected-generation-evidence-sha256",expected]
    runtime=["--runtime",str(profile.bench_root/"runtime"),"--baseline",str(profile.baseline),
             "--cert",str(profile.cert),"--key",str(profile.key)]
    if mode=="bootstrap":
        if recovery_sha is not None:raise ReleaseError("Reviewed recovery profile cannot bootstrap a fresh host")
        if not confirm:raise ReleaseError("Explicit new TEST host confirmation required")
        return base+["bootstrap-local",*runtime,"--expected-manifest-sha256",profile.baseline_sha]
    if mode=="watch":
        if profile.ci_policy is None:raise ReleaseError("Reviewed CI policy is not configured")
        args=base+["watch",*runtime,"--expected-baseline-manifest-sha256",profile.baseline_sha,
                   "--ci-policy",str(profile.ci_policy),"--ci-policy-sha256",profile.ci_sha]
        if profile.migration_sha:args+=["--migration-evidence-sha256",profile.migration_sha]
        if recovery_sha:args+=["--recovery-generation-evidence-sha256",recovery_sha]
        if once:args.append("--once")
        return args
    if mode=="session":
        if output is None or sum((tiles,master,selected))>1 or (onsite_browser and private_browser) or (selected_tiles and prepare_selected) or ((prepare_selected or onsite_browser or private_browser or selected_tiles) and not selected):
            raise ReleaseError("Separate private account or Master terminal session required")
        args=base+["session","--bind",profile.bind,"--output",str(output),"--lifetime",str(profile.lifetime)]
        for address in profile.clients:args+=["--client",address]
        if tiles:args.append("--tiles")
        if selected:
            if profile.migration_sha is None:raise ReleaseError("Reviewed selected TEST credential generation required")
            args+=["--selected-credential-evidence-sha256",profile.migration_sha]
            if recovery_sha:args+=["--selected-recovery-evidence-sha256",recovery_sha]
            if prepare_selected:args.append("--prepare-selected-training")
            if onsite_browser:args.append("--onsite-browser")
            if private_browser:args.append("--private-browser")
            if selected_tiles:args.append("--selected-tiles")
        if master:
            if profile.owner_bind is None:raise ReleaseError("Approved local owner inventory and ULA required")
            args+=["--owner-bind-ipv6",profile.owner_bind,"--owner-inventory",str(profile.owner_inventory)]
            if profile.promotion:
                for name,value in zip(("promotion-baseline","promotion-baseline-key","promotion-candidate",
                                       "promotion-candidate-key","owner-candidate-inventory"),profile.promotion):
                    args+=["--"+name,str(value)]
        return args
    raise ReleaseError("Unsupported TEST operator command")


def main(argv=None):
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--profile",required=True,type=Path,help="Private local TEST operator profile")
    modes=parser.add_subparsers(dest="mode",required=True)
    for name in ("profile-check","status","generation-status","generation-store-status","service-status","service-start","service-stop"):modes.add_parser(name)
    def database_lab_arguments(parser):
        parser.add_argument("--expected-profile-sha256",required=True)
        parser.add_argument("--expected-host-binding-sha256",required=True)
        parser.add_argument("--expected-current-manifest-sha256",required=True)
    database_lab_arguments(modes.add_parser("database-lab-preview",help="Review new independent empty owning TEST databases only"))
    lab=modes.add_parser("database-lab-create",help="Create only new independent TEST owning stores, never adopt into active generation")
    database_lab_arguments(lab)
    lab.add_argument("--expected-plan-sha256",required=True)
    lab.add_argument("--output-dir",required=True,type=Path)
    lab.add_argument("--confirm-new-test-database-lab",required=True,action="store_true")
    for mode in ("database-lab-inspect","database-lab-backup-restore","database-lab-recovery-verify","database-lab-recovery-report-export"):
        lab_command=modes.add_parser(mode,help="Receipt-bound local TEST empty lab inspection or isolated recovery proof")
        database_lab_arguments(lab_command)
        lab_command.add_argument("--expected-plan-sha256",required=True)
        lab_command.add_argument("--expected-receipt-sha256",required=True)
        lab_command.add_argument("--lab-dir",type=Path,required=True)
        if mode in ("database-lab-backup-restore","database-lab-recovery-verify","database-lab-recovery-report-export"):
            lab_command.add_argument("--backup-key",type=Path,required=True)
            lab_command.add_argument("--expected-backup-key-sha256",required=True)
        if mode=="database-lab-backup-restore":
            lab_command.add_argument("--output-dir",type=Path,required=True)
            lab_command.add_argument("--confirm-isolated-test-restore",action="store_true",required=True)
        if mode in ("database-lab-recovery-verify","database-lab-recovery-report-export"):
            lab_command.add_argument("--proof-dir",type=Path,required=True)
            lab_command.add_argument("--expected-recovery-receipt-sha256",required=True)
        if mode=="database-lab-recovery-report-export":
            lab_command.add_argument("--output-report",type=Path,required=True)
            lab_command.add_argument("--confirm-reviewed-test-recovery-report",action="store_true",required=True)
    report_read=modes.add_parser("database-lab-recovery-report-read",help="Read explicitly historical pinned TEST lab recovery report without backup key")
    database_lab_arguments(report_read)
    report_read.add_argument("--report",type=Path,required=True)
    report_read.add_argument("--expected-report-sha256",required=True)
    lab_export=modes.add_parser("database-lab-dashboard-plan-export",help="Exclusive private exact-current local TEST lab dashboard plan")
    database_lab_arguments(lab_export)
    lab_export.add_argument("--workspace",type=Path,required=True)
    lab_export.add_argument("--output-plan",type=Path,required=True)
    lab_export.add_argument("--backup-key",type=Path)
    lab_export.add_argument("--expected-backup-key-sha256")
    lab_export.add_argument("--confirm-local-test-lab-plan",action="store_true",required=True)
    modes.add_parser("rollback-rehearsal-status",help="Read local TEST rollback rehearsal evidence, never activate")
    rehearsal=modes.add_parser("arm-rollback-rehearsal",help="Arm one exact local TEST rollback fault after real health; never approve or activate")
    rehearsal.add_argument("--expected-current-manifest-sha256",required=True)
    rehearsal.add_argument("--expected-candidate-manifest-sha256",required=True)
    rehearsal.add_argument("--confirm-test-rollback-rehearsal",action="store_true",required=True)
    review=modes.add_parser("reg-migration-preview",help="Copy-only reviewed synthetic Registration12→13 rehearsal")
    review.add_argument("--candidate",required=True,type=Path)
    review.add_argument("--expected-current-manifest-sha256",required=True)
    review.add_argument("--expected-candidate-manifest-sha256",required=True)
    cred_review=modes.add_parser("credential-migration-preview",help="Copy-only reviewed Staff16→18 and optional Registration12→13 rehearsal")
    cred_review.add_argument("--candidate",required=True,type=Path)
    cred_review.add_argument("--expected-current-manifest-sha256",required=True)
    cred_review.add_argument("--expected-candidate-manifest-sha256",required=True)
    cred_stage=modes.add_parser("credential-migration-stage",help="Stage exact independently reviewed TEST credential copies; never activate")
    cred_stage.add_argument("--candidate",required=True,type=Path)
    cred_stage.add_argument("--expected-current-manifest-sha256",required=True)
    cred_stage.add_argument("--expected-candidate-manifest-sha256",required=True)
    cred_stage.add_argument("--expected-source-state-sha256",required=True)
    cred_stage.add_argument("--confirm-test-generation",action="store_true",required=True)
    cred_verify=modes.add_parser("credential-generation-verify",help="Verify inert credential generation; no selection")
    cred_verify.add_argument("--candidate",required=True,type=Path)
    cred_verify.add_argument("--expected-generation-evidence-sha256",required=True)
    for mode in ("recovery-cache-preview","recovery-cache-stage","recovery-cache-verify","recovery-owner-successor-preview","recovery-owner38-preview"):
        recovery=modes.add_parser(mode,help="Fetch approved signed TEST recovery candidate, preview or stage only")
        recovery.add_argument("--trusted-native-p256-key",required=True,type=Path)
        recovery.add_argument("--trusted-native-p256-key-sha256",required=True)
        recovery.add_argument("--expected-current-manifest-sha256",required=True)
        recovery.add_argument("--expected-candidate-manifest-sha256",required=True)
        if mode=="recovery-cache-stage":
            recovery.add_argument("--expected-source-continuity-sha256",required=True)
            recovery.add_argument("--confirm-test-generation",action="store_true",required=True)
        if mode=="recovery-cache-verify":
            recovery.add_argument("--expected-generation-evidence-sha256",required=True)
    review_plan=modes.add_parser("recovery-review-plan-export",help="Export separate independently pinned private TEST plan; no activation")
    review_plan.add_argument("--expected-profile-sha256",required=True)
    review_plan.add_argument("--trusted-native-p256-key",type=Path,required=True)
    review_plan.add_argument("--trusted-native-p256-key-sha256",required=True)
    review_plan.add_argument("--expected-current-manifest-sha256",required=True)
    review_plan.add_argument("--expected-candidate-manifest-sha256",required=True)
    review_plan.add_argument("--confirm-reviewed-test-plan",action="store_true",required=True)
    profile_export=modes.add_parser("recovery-profile-export",help="Reverify independent inert evidence and export separate v2 TEST profile only")
    profile_export.add_argument("--recovery-review-plan",type=Path,required=True)
    profile_export.add_argument("--expected-recovery-review-plan-sha256",required=True)
    profile_export.add_argument("--expected-generation-evidence-sha256",required=True)
    profile_export.add_argument("--confirm-reviewed-test-profile",action="store_true",required=True)
    service_plan=modes.add_parser("service-plan",help="Export a reviewed TEST user unit, no installation")
    service_plan.add_argument("--output-dir",type=Path,required=True)
    dashboard=modes.add_parser("dashboard",help="Onsite private TEST dashboard; no browser Master API")
    dashboard.add_argument("--recovery-review-plan",type=Path,help="Optional independently reviewed private TEST plan")
    dashboard.add_argument("--expected-recovery-review-plan-sha256",help="Exact independently reviewed plan digest")
    dashboard.add_argument("--database-lab-workspace",type=Path,help="Optional existing private isolated TEST lab parent")
    dashboard.add_argument("--expected-lab-profile-sha256")
    dashboard.add_argument("--expected-lab-host-binding-sha256")
    dashboard.add_argument("--database-lab-key",type=Path,help="Optional private TEST backup key; never shown in browser")
    dashboard.add_argument("--expected-lab-key-sha256")
    dashboard.add_argument("--database-lab-review-plan",type=Path)
    dashboard.add_argument("--expected-lab-review-plan-sha256")
    def relay_arguments(relay):
        relay.add_argument("--expected-profile-sha256",required=True)
        relay.add_argument("--status-config",required=True,type=Path)
        relay.add_argument("--expected-status-config-sha256",required=True)
        relay.add_argument("--status-certificate-sha256",required=True)
        relay.add_argument("--status-tls-key",required=True,type=Path)
    relay_arguments(modes.add_parser("owner-status-relay",help="Separate private read-only Master TEST status provider"))
    relay_plan=modes.add_parser("owner-status-service-plan",help="Export independent TEST relay unit only; no installation")
    relay_arguments(relay_plan)
    relay_plan.add_argument("--output-dir",required=True,type=Path)
    diag_plan=modes.add_parser("owner-diagnostics-plan",help="Export reviewed registered TEST host diagnostics config only")
    relay_arguments(diag_plan)
    diag_plan.add_argument("--registered-profile-root",required=True,type=Path)
    diag_plan.add_argument("--registered-profile-sha256",required=True)
    diag_plan.add_argument("--output-dir",required=True,type=Path)
    for mode in ("owner-status-service-status","owner-status-service-start","owner-status-service-stop"):
        relay_arguments(modes.add_parser(mode))


    def wake_arguments(relay):
        relay.add_argument("--expected-profile-sha256",required=True)
        relay.add_argument("--wake-config",required=True,type=Path)
        relay.add_argument("--expected-wake-config-sha256",required=True)
        relay.add_argument("--wake-certificate-sha256",required=True)
        relay.add_argument("--wake-tls-key",required=True,type=Path)
        relay.add_argument("--status-config",required=True,type=Path)
        relay.add_argument("--expected-status-config-sha256",required=True)
    wake_arguments(modes.add_parser("owner-wake-relay",help="Separate private Master TEST earlier-check relay only"))
    wake_plan=modes.add_parser("owner-wake-service-plan",help="Export reviewed separate TEST wake relay unit only; no installation")
    wake_arguments(wake_plan)
    wake_plan.add_argument("--output-dir",required=True,type=Path)
    for mode in ("owner-wake-service-status","owner-wake-service-start","owner-wake-service-stop"):
        wake_arguments(modes.add_parser(mode))
    def report_arguments(relay):
        relay.add_argument("--expected-profile-sha256",required=True)
        relay.add_argument("--report-config",type=Path,required=True)
        relay.add_argument("--expected-report-config-sha256",required=True)
        relay.add_argument("--report-certificate-sha256",required=True)
        relay.add_argument("--report-tls-key",type=Path,required=True)
        relay.add_argument("--status-config",type=Path,required=True)
        relay.add_argument("--expected-status-config-sha256",required=True)
        relay.add_argument("--expected-host-binding-sha256",required=True)
    report_arguments(modes.add_parser("owner-reports-relay",help="Separate private Master TEST redacted reports only"))
    registered_report_plan=modes.add_parser("owner-registered-reports-plan",help="Export independent reviewed registered TEST reports capability")
    report_arguments(registered_report_plan)
    registered_report_plan.add_argument("--registered-profile-root",type=Path,required=True)
    registered_report_plan.add_argument("--registered-profile-sha256",required=True)
    registered_report_plan.add_argument("--output-dir",type=Path,required=True)
    report_plan=modes.add_parser("owner-reports-service-plan",help="Export independent TEST reports unit only")
    report_arguments(report_plan)
    report_plan.add_argument("--output-dir",required=True,type=Path)
    for mode in ("owner-reports-service-status","owner-reports-service-start","owner-reports-service-stop"):
        report_arguments(modes.add_parser(mode))

    def store_inventory_arguments(parser):
        parser.add_argument("--expected-profile-sha256",required=True)
        parser.add_argument("--store-config",required=True,type=Path)
        parser.add_argument("--expected-store-config-sha256",required=True)
        parser.add_argument("--store-certificate-sha256",required=True)
        parser.add_argument("--store-tls-key",required=True,type=Path)
        parser.add_argument("--status-config",required=True,type=Path)
        parser.add_argument("--expected-status-config-sha256",required=True)
        parser.add_argument("--report-config",required=True,type=Path)
        parser.add_argument("--expected-report-config-sha256",required=True)
        parser.add_argument("--expected-host-binding-sha256",required=True)
    store_inventory_arguments(modes.add_parser("owner-store-inventory-relay",help="Separate private TEST owning-store inventory only; no management"))
    store_plan=modes.add_parser("owner-registered-store-inventory-plan",help="Export independently reviewed registered TEST store inventory capability")
    store_inventory_arguments(store_plan)
    store_plan.add_argument("--registered-profile-root",type=Path,required=True)
    store_plan.add_argument("--registered-profile-sha256",required=True)
    store_plan.add_argument("--output-dir",type=Path,required=True)

    boot=modes.add_parser("bootstrap",help="New disposable signed baseline; never overwrite")
    boot.add_argument("--confirm-new-test-host",action="store_true",required=True)
    watch=modes.add_parser("watch",help="Signed approved-CI-only test watch; Ctrl-C stops")
    watch.add_argument("--once",action="store_true")
    watch.add_argument("--expected-profile-sha256",help="Exact private profile digest required by persistent TEST user service")
    session=modes.add_parser("session",help="Bounded disposable, Master or selected persistent TEST session")
    ui=session.add_mutually_exclusive_group()
    ui.add_argument("--tiles",action="store_true");ui.add_argument("--master",action="store_true")
    ui.add_argument("--selected",action="store_true",help="Persistent selected native TEST accounts, using the profile generation evidence")
    session.add_argument("--prepare-selected-training",action="store_true",help="With --selected, explicitly prepare free synthetic training data.")
    browser=session.add_mutually_exclusive_group()
    browser.add_argument("--onsite-browser",action="store_true",help="With --selected, open a separate loopback-only account Website.")
    browser.add_argument("--private-browser",action="store_true",help="With --selected, open an exact reviewed Website on the approved private peer list.")
    session.add_argument("--selected-tiles",action="store_true",help="With --selected, show local status/stop tiles after training preparation.")
    args=parser.parse_args(argv)
    try:
        profile=load_profile(args.profile,expected_sha=getattr(args,"expected_profile_sha256",None))
        if probe(ROOT)["candidate_host_platform"]!=profile.host_platform:
            raise ReleaseError("Actual host architecture/ABI does not match TEST profile")
        if args.mode.startswith("service-"):
            from profile_service import service_command
            print(json.dumps(service_command(args.profile,profile,args.mode,getattr(args,"output_dir",None)),sort_keys=True))
            return 0
        if args.mode=="watch" and args.expected_profile_sha256 is not None:
            from profile_service import existing_host
            existing_host(profile)
        if args.mode=="profile-check":
            info={"profile":"test","status":"verified-local-profile","host_platform":profile.host_platform,
                "baseline_manifest_sha256":profile.baseline_sha,"ci_policy_configured":profile.ci_policy is not None,
                "generation_review_configured":profile.migration_sha is not None,"owner_session_configured":profile.owner_bind is not None,
                "actual_target_approval":False,"deployment_authorized":False}
            if profile.recovery_sha:info["recovery_review_configured"]=True
            print(json.dumps(info,sort_keys=True))
            return 0
        if args.mode.startswith("owner-status-service-"):
            from owner_status_service import service_command as relay_service
            print(json.dumps(relay_service(args.mode,args.profile,args.expected_profile_sha256,args.status_config,args.expected_status_config_sha256,
                args.status_certificate_sha256,args.status_tls_key,getattr(args,"output_dir",None)),sort_keys=True))
            return 0
        if args.mode=="owner-diagnostics-plan":
            from owner_diagnostics_plan import export
            print(json.dumps(export(args.profile,args.expected_profile_sha256,args.status_config,args.expected_status_config_sha256,
                args.status_certificate_sha256,args.status_tls_key,args.registered_profile_root,args.registered_profile_sha256,args.output_dir),sort_keys=True))
            return 0
        if args.mode=="owner-status-relay":
            from owner_status_relay import serve
            return serve(args.profile,args.expected_profile_sha256,args.status_config,args.expected_status_config_sha256,
                         args.status_certificate_sha256,args.status_tls_key)
        if args.mode.startswith("owner-wake-service-"):
            from owner_wake_service import service_command as wake_service
            print(json.dumps(wake_service(args.mode,args.profile,args.expected_profile_sha256,args.wake_config,
                args.expected_wake_config_sha256,args.wake_certificate_sha256,args.wake_tls_key,args.status_config,
                args.expected_status_config_sha256,getattr(args,"output_dir",None)),sort_keys=True))
            return 0
        if args.mode=="owner-wake-relay":
            from owner_wake_relay import serve
            return serve(args.profile,args.expected_profile_sha256,args.wake_config,args.expected_wake_config_sha256,
                         args.wake_certificate_sha256,args.wake_tls_key,args.status_config,args.expected_status_config_sha256)
        if args.mode=="owner-registered-reports-plan":
            from owner_reports_plan import export
            print(json.dumps(export(args.profile,args.expected_profile_sha256,args.report_config,args.expected_report_config_sha256,
                args.report_certificate_sha256,args.report_tls_key,args.status_config,args.expected_status_config_sha256,
                args.expected_host_binding_sha256,args.registered_profile_root,args.registered_profile_sha256,args.output_dir),sort_keys=True))
            return 0
        if args.mode.startswith("owner-reports-service-"):
            from owner_reports_service import service_command as relay_service
            print(json.dumps(relay_service(args.mode,args.profile,args.expected_profile_sha256,args.report_config,args.expected_report_config_sha256,
                args.report_certificate_sha256,args.report_tls_key,args.status_config,args.expected_status_config_sha256,
                args.expected_host_binding_sha256,getattr(args,"output_dir",None)),sort_keys=True))
            return 0
        if args.mode=="owner-reports-relay":
            from owner_reports_relay import serve
            return serve(args.profile,args.expected_profile_sha256,args.report_config,args.expected_report_config_sha256,
                         args.report_certificate_sha256,args.report_tls_key,args.status_config,args.expected_status_config_sha256,
                         args.expected_host_binding_sha256)
        if args.mode=="owner-registered-store-inventory-plan":
            from owner_store_inventory_plan import export
            print(json.dumps(export(args.profile,args.expected_profile_sha256,args.store_config,args.expected_store_config_sha256,
                args.store_certificate_sha256,args.store_tls_key,args.status_config,args.expected_status_config_sha256,
                args.report_config,args.expected_report_config_sha256,args.expected_host_binding_sha256,
                args.registered_profile_root,args.registered_profile_sha256,args.output_dir),sort_keys=True))
            return 0
        if args.mode=="owner-store-inventory-relay":
            from owner_store_inventory_relay import serve
            return serve(args.profile,args.expected_profile_sha256,args.store_config,args.expected_store_config_sha256,
                         args.store_certificate_sha256,args.store_tls_key,args.status_config,args.expected_status_config_sha256,
                         args.report_config,args.expected_report_config_sha256,args.expected_host_binding_sha256)
        if args.mode in ("database-lab-preview","database-lab-create"):
            from database_lab import preview,create
            base=(args.profile,args.expected_profile_sha256,args.expected_host_binding_sha256,args.expected_current_manifest_sha256)
            result=preview(*base) if args.mode=="database-lab-preview" else create(*base,args.expected_plan_sha256,args.output_dir)
            print(json.dumps(result,sort_keys=True));return 0
        if args.mode=="database-lab-recovery-report-export":
            from database_lab_recovery_report import export
            result=export(args.profile,args.expected_profile_sha256,args.expected_host_binding_sha256,args.expected_current_manifest_sha256,
                          args.expected_plan_sha256,args.expected_receipt_sha256,args.lab_dir,key_path=args.backup_key,
                          key_sha=args.expected_backup_key_sha256,proof_dir=args.proof_dir,proof_sha=args.expected_recovery_receipt_sha256,output=args.output_report)
            print(json.dumps(result,sort_keys=True));return 0
        if args.mode=="database-lab-recovery-report-read":
            from database_lab_recovery_report import read
            result=read(args.profile,args.expected_profile_sha256,args.expected_host_binding_sha256,args.expected_current_manifest_sha256,args.report,args.expected_report_sha256)
            print(json.dumps(result,sort_keys=True));return 0
        if args.mode in ("database-lab-inspect","database-lab-backup-restore","database-lab-recovery-verify"):
            from database_lab_recovery import inspect,rehearse
            base=(args.profile,args.expected_profile_sha256,args.expected_host_binding_sha256,args.expected_current_manifest_sha256,
                  args.expected_plan_sha256,args.expected_receipt_sha256,args.lab_dir)
            if args.mode=="database-lab-recovery-verify":
                from database_lab_recovery_verify import verify_recovery
                result=verify_recovery(*base,key_path=args.backup_key,key_sha=args.expected_backup_key_sha256,
                                       proof_dir=args.proof_dir,proof_sha=args.expected_recovery_receipt_sha256)
            elif args.mode=="database-lab-inspect":result=inspect(*base)
            else:result=rehearse(*base,key_path=args.backup_key,key_sha=args.expected_backup_key_sha256,output=args.output_dir)
            print(json.dumps(result,sort_keys=True));return 0
        if args.mode=="database-lab-dashboard-plan-export":
            from profile_database_lab_plan import export
            result=export(args.profile,args.expected_profile_sha256,args.expected_host_binding_sha256,args.expected_current_manifest_sha256,
                          args.workspace,args.output_plan,args.backup_key,args.expected_backup_key_sha256)
            print(json.dumps(result,sort_keys=True));return 0
        if args.mode=="rollback-rehearsal-status":
            from bench_update.rollback_rehearsal import status as rehearsal_status
            result=rehearsal_status(profile.bench_root/"host",profile.bench_root/"cache",profile.trusted.read_bytes(),profile.host_platform)
            print(json.dumps(result,sort_keys=True),flush=True)
            return 0
        if args.mode=="arm-rollback-rehearsal":
            if not sys.stdin.isatty() or not sys.stdout.isatty() or profile.ci_policy is None:
                raise ReleaseError("Local interactive reviewed TEST CI profile required")
            from bench_update.rollback_rehearsal import arm
            result=arm(profile.bench_root/"host",profile.bench_root/"cache",profile.trusted.read_bytes(),
                profile.host_platform,args.expected_current_manifest_sha256,args.expected_candidate_manifest_sha256,
                confirm_test=args.confirm_test_rollback_rehearsal)
            print(json.dumps(result,sort_keys=True),flush=True)
            return 0
        if args.mode=="recovery-review-plan-export":
            from recovery_profile_export import export_plan
            result=export_plan(args.profile,profile,args.expected_profile_sha256,args.trusted_native_p256_key,
                args.trusted_native_p256_key_sha256,args.expected_current_manifest_sha256,
                args.expected_candidate_manifest_sha256,confirm=args.confirm_reviewed_test_plan)
            print(json.dumps(result,sort_keys=True),flush=True)
            return 0
        if args.mode=="recovery-profile-export":
            from recovery_profile_export import export_profile
            result=export_profile(args.profile,profile,args.recovery_review_plan,args.expected_recovery_review_plan_sha256,
                args.expected_generation_evidence_sha256,confirm=args.confirm_reviewed_test_profile)
            print(json.dumps(result,sort_keys=True),flush=True)
            return 0
        if args.mode=="dashboard":
            if not sys.stdin.isatty() or not sys.stdout.isatty():raise ReleaseError("Interactive local terminal required")
            from profile_dashboard import run_dashboard
            return run_dashboard(args.profile,profile,recovery_plan_path=args.recovery_review_plan,
                                 recovery_plan_sha=args.expected_recovery_review_plan_sha256,lab_workspace=args.database_lab_workspace,
                                 lab_profile_sha=args.expected_lab_profile_sha256,lab_host_sha=args.expected_lab_host_binding_sha256,
                                 lab_key_path=args.database_lab_key,lab_key_sha=args.expected_lab_key_sha256,
                                 lab_plan_path=args.database_lab_review_plan,lab_plan_sha=args.expected_lab_review_plan_sha256)
        output=None
        if args.mode=="session":
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                raise ReleaseError("Interactive local terminal required")
            if (args.prepare_selected_training or args.onsite_browser or args.private_browser or args.selected_tiles) and not args.selected:raise ReleaseError("Select persistent TEST mode for preparation")
            if args.selected_tiles and args.prepare_selected_training:raise ReleaseError("Prepare selected training in local terminal first")
            if args.selected and profile.migration_sha is None:raise ReleaseError("Reviewed selected TEST credential generation required")
            if args.master and profile.owner_bind is None:
                raise ReleaseError("Approved local owner inventory and ULA required")
            # Fresh session trust output path; never replace existing output.
            parent=protected_dir(profile.bench_root/"sessions")
            output=parent/(datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+str(uuid4()))
        reg_review=(args.candidate,args.expected_current_manifest_sha256,args.expected_candidate_manifest_sha256) if args.mode in ("reg-migration-preview","credential-migration-preview") else None
        cred_stage=(args.candidate,args.expected_current_manifest_sha256,args.expected_candidate_manifest_sha256,args.expected_source_state_sha256) if args.mode=="credential-migration-stage" else None
        cred_verify=(args.candidate,args.expected_generation_evidence_sha256) if args.mode=="credential-generation-verify" else None
        recovery_delivery=(args.trusted_native_p256_key,args.trusted_native_p256_key_sha256,
            args.expected_current_manifest_sha256,args.expected_candidate_manifest_sha256,
            getattr(args,"expected_source_continuity_sha256",None),getattr(args,"confirm_test_generation",False)) if args.mode in ("recovery-cache-preview","recovery-cache-stage","recovery-cache-verify","recovery-owner-successor-preview","recovery-owner38-preview") else None
        cmd=command(profile,args.mode,recovery_delivery=recovery_delivery,recovery_evidence=getattr(args,"expected_generation_evidence_sha256",None) if args.mode=="recovery-cache-verify" else None,once=getattr(args,"once",False),tiles=getattr(args,"tiles",False),
                    master=getattr(args,"master",False),confirm=getattr(args,"confirm_new_test_host",False),output=output,reg_review=reg_review,credential_stage=cred_stage,credential_verify=cred_verify,
                    selected=getattr(args,"selected",False),prepare_selected=getattr(args,"prepare_selected_training",False),onsite_browser=getattr(args,"onsite_browser",False),private_browser=getattr(args,"private_browser",False),selected_tiles=getattr(args,"selected_tiles",False))
        if output is not None:print(("Selected persistent TEST session trust output:" if args.selected else "Disposable session trust output:"),output,flush=True)
        return run(cmd,cwd=ROOT,check=False).returncode
    except (OSError,ValueError,TypeError,RuntimeError,ReleaseError):
        print("Private TEST operator profile, trust, architecture or requested operation denied.",file=sys.stderr)
        return 2
    except KeyboardInterrupt:return 0


if __name__=="__main__":raise SystemExit(main())
