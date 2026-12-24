"""Exact current synthetic owning-domain stack through one private account origin.

Development-only. No signed production activation, old provider proof export, public listener,
real owner operation or real user enrollment. Physical hardware acceptance remains separate.
"""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import run as run_child
import re
import json,select,sys,os,stat
from native_bench.providers import build_providers
from native_bench import round2_cohort,identity_cohort,attendance_cohort,wake_cohort,department_cohort,role_cohort,pairing_cohort

PINNED={
    "staff":"0daaa0a75f244d82ba0ea52dadb724f265783fd503d97b5ab4174f9ca3b9c394",
    "reg":"89d863b0a98a5085cebd114c2ba5f95faf765045cf39dcdf6701ff8b8af7112e",
    "website":"e116ed9231fc41b4c4efbb36727f0e88451c28cb640ac83c1b397d0140b38a38",
}
WEBSITE_ROUND2="0a953cdb4d86ea2e874bbb18f4e1253b1f52d384ca86b2b570d668a3a9fd37a6"
OWNER_SERVICE="43540cb9204c415f450a2d1e7a111d4111313fe2c82b5633549c780ce0508122"
FOUNDATION={
    "lfc-foundation-0.1.0-dev.55.pyz":"35ef9b1818a43ebb5d9b29f4db8536b809494fc23f6ff318ce12c5b3f6ed3836",
    "lfc-foundation-0.1.0-dev.55-shared.zip":"18145f1e1a480945081889a82a47ac33b8c9131980ea0571377fd22a715b9c8b",
}

def stage(path,digest,target):
    # Verify the actual bytes subsequently imported from the private staging root.
    limit=64*1024*1024
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as source:
        info=os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0<info.st_size<=limit:raise ValueError("Exact reviewed development artifact required.")
        data=source.read(limit+1);after=os.fstat(source.fileno())
        if len(data)!=info.st_size or (info.st_size,info.st_mtime_ns,info.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns) or sha256(data).hexdigest() not in (digest if type(digest) is tuple else (digest,)):
            raise ValueError("Exact reviewed development artifact required.")
    with target.open("xb") as out:out.write(data)
    return target

def export_trust(gateway,output,website=None):
    if output.exists() or output.is_symlink():raise ValueError("New public trust output directory required.")
    output.mkdir(mode=0o700)
    (output/"lfc-public-test-ca.der").write_bytes(gateway.certificate.read_bytes())
    metadata={"origin":gateway.origin,"certificate_sha256":gateway.fingerprint,"profile":"synthetic-test"}
    if website:metadata["website_origin"]=website
    (output/"connection.json").write_text(json.dumps(metadata,indent=2)+"\n")

def menu(gateway,output,owner=None,website=None,staff_training=None):
    # Public trust bootstrap only. No code or provider secret on disk.
    export_trust(gateway,output,website)
    print("LFC synthetic account test — one HTTPS address:",gateway.origin,flush=True)
    print("Independent certificate SHA-256:",gateway.fingerprint,flush=True)
    print("Public Windows certificate:",output/"lfc-public-test-ca.der",flush=True)
    if website:print("Viewable public Website HTTPS:",website,flush=True)
    if gateway.local_attendee_available():
        print("Synthetic attendee account signup/sign-in enabled on this same private address; disposable session data only.",flush=True)
    if gateway.local_staff_available() and staff_training is not None:
        print("Invitation-only synthetic Staff password + authenticator accounts enabled; local training enrollment only.",flush=True)
    print("No provider credentials exported. Codes expire in 120 seconds and work once.",flush=True)
    if owner is not None:
        owner.export_public(output/"owner")
        print("Separate approved-device ULA Master endpoint:",owner.origin,flush=True)
        print("Independent owner certificate SHA-256:",sha256(owner.certificate).hexdigest(),flush=True)
        print("Public owner profiles:",output/"owner",flush=True)
        print("Owner proof is local synthetic MFA only, requires approved IPv6 and signed device request.",flush=True)
    while gateway.active():
        print("1 Windows staff | 2 Android attendee | 3 Android staff | 4 status"+(" | 5 current Master Windows proof | 6 current Master Android proof" if owner else "")+(" | 7 export approved device profiles" if owner else "")+" | 0 stop",flush=True)
        if staff_training is not None and gateway.local_staff_available():
            print("8 Enroll disposable Staff training account (local terminal only)",flush=True)
        short_clients={"11":"windows-staff","12":"android-attendee","13":"android-staff"}
        available={selection:client for selection,client in short_clients.items() if gateway.manual_available(client)}
        if available:print("Manual short code: "+" | ".join(selection+" "+client for selection,client in available.items()),flush=True)
        qr_clients={selection:client for selection,client in {"21":"windows-staff","22":"android-attendee","23":"android-staff"}.items() if gateway.qr_available(client)}
        if qr_clients:print("Scan QR: "+" | ".join(selection+" "+client for selection,client in qr_clients.items()),flush=True)
        while gateway.active():
            if select.select([sys.stdin],[],[],.5)[0]:break
        if not gateway.active():break
        selection=sys.stdin.readline().strip()
        if selection in ("","0"):break
        if selection=="8" and staff_training is not None and gateway.local_staff_available():
            from native_bench.local_staff_terminal import enroll_training
            try:enroll_training(gateway,staff_training)
            except (KeyboardInterrupt,EOFError):print("Training enrollment cancelled.",flush=True)
            continue
        if selection=="4":print("Active:",gateway.origin,flush=True);continue
        if owner is not None and selection in ("5","6"):
            client="windows" if selection=="5" else "android"
            print("Current private synthetic Master "+client+" proof:",owner.proof(client),flush=True);continue
        if owner is not None and selection=="7":
            from lfc_foundation.values import new_id
            directory=output/("owner-profiles-"+new_id())
            try:
                owner.export_public(directory);print("Public approved device profiles:",directory,flush=True)
            except (ValueError,OSError):print("Approved profiles unavailable or bench expired.",flush=True)
            continue
        if selection in qr_clients:
            try:
                from native_bench.pairing_qr import terminal
                print("Scan only from this trusted local operator display; expires in 120 seconds.",flush=True)
                print(terminal(gateway.qr(qr_clients[selection])),flush=True)
            except (ValueError,RuntimeError):print("QR unavailable. Request a fresh manual code.",flush=True)
            continue
        client={"1":"windows-staff","2":"android-attendee","3":"android-staff"}.get(selection) or available.get(selection)
        if client:
            try:
                code=gateway.code(client,manual=True) if selection in available else gateway.code(client)
                print("One-use",client,"code:",code,flush=True)
            except (ValueError,RuntimeError):print("Code unavailable or capacity reached.",flush=True)
    print("Synthetic server stopping. Public trust export contains no credentials.",flush=True)

def reviewed_pins(args):
    """Separate host trust verification; no host Foundation import in this process."""
    expected=getattr(args,"reviewed_manifest_sha256",None)
    key=getattr(args,"reviewed_key_hex",None);host=getattr(args,"reviewed_host_platform",None)
    present=any(x is not None for x in (expected,key,host))
    if args.cohort!="round3-reviewed-pairing":
        if present:raise ValueError("Reviewed manifest inputs require the reviewed adapter")
        return None
    if (type(expected) is not str or not re.fullmatch(r"[a-f0-9]{64}",expected)
            or type(key) is not str or not re.fullmatch(r"[a-f0-9]{64}",key) or type(host) is not str):
        raise ValueError("Independent exact TEST manifest and child trust required")
    if args.self_test and args.owner_service is None:
        raise ValueError("Reviewed connected self-test requires the complete owner lane")
    root=args.foundation.absolute()
    helper=Path(__file__).resolve().with_name("reviewed_pairing_projection.py")
    result=run_child([sys.executable,"-E",str(helper),"--release",str(root),
            "--manifest-sha256",expected,"--trusted-key-hex",key,"--host-platform",host],
            capture_output=True,timeout=45,check=False)
    if result.returncode!=0 or len(result.stdout)>8192:raise ValueError("Reviewed connected artifact verification denied")
    value=json.loads(result.stdout)
    if set(value)!={"foundation","providers"} or set(value["providers"])!={"staff","reg","website","owner-service"}:
        raise ValueError("Invalid reviewed connected artifact projection")
    for name,row in value["providers"].items():
        path=getattr(args,name.replace("-","_"))
        if path is None and name=="owner-service":continue
        if path is None or path.absolute()!=root/row["name"]:
            raise ValueError("Reviewed provider path differs from signed lane")
    return value

def run(args):
    reviewed=reviewed_pins(args)
    cohort_name="round3-pairing" if reviewed is not None else args.cohort
    selected_fd=getattr(args,"selected_context_fd",None)
    recovery_fd=getattr(args,"selected_recovery_context_fd",None)
    if selected_fd is not None and recovery_fd is not None:raise ValueError("Choose one sealed selected context")
    recovery_selected=recovery_fd is not None
    selected=selected_fd is not None or recovery_selected
    prepare_selected=getattr(args,"prepare_selected_training",False)
    onsite_browser=getattr(args,"onsite_browser",False)
    private_browser=getattr(args,"private_browser",False)
    selected_tiles=getattr(args,"selected_tiles",False)
    if selected_tiles and prepare_selected:raise ValueError("Prepare selected training in the local terminal first")
    if onsite_browser and private_browser:raise ValueError("Choose one selected browser binding")
    if (prepare_selected or onsite_browser or private_browser or selected_tiles) and not selected:raise ValueError("Selected TEST context required")
    if selected and (reviewed is None or args.self_test or args.tiles or args.owner_service is None or
                     args.owner_bind_ipv6 or args.owner_inventory is not None or
                     getattr(args,"supervisor_status_fd",None) is not None or getattr(args,"supervisor_wake_fd",None) is not None):
        raise ValueError("Separate selected native TEST account session requires complete reviewed cohort and local terminal")
    owner_binding=None
    if args.owner_service is not None and not selected:
        if args.tiles:raise ValueError("Master enrollment/proof display is SSH terminal only, never browser tiles.")
        if args.self_test:
            if args.owner_bind_ipv6 or args.owner_inventory:raise ValueError("Self-test generates disposable owner keys; no real inventory.")
            owner_binding=("::1",None,True)
        else:
            if not args.owner_bind_ipv6 or args.owner_inventory is None:raise ValueError("Explicit approved synthetic owner inventory and ULA bind required.")
            owner_binding=(args.owner_bind_ipv6,args.owner_inventory.absolute(),False)
    elif args.owner_bind_ipv6 or args.owner_inventory:raise ValueError("Exact owner service required.")
    status_context=None
    if getattr(args,"supervisor_status_fd",None) is not None:
        if owner_binding is None or cohort_name not in ("round2-level0","round2-attendance","round2-wake","round2-department","round2-role","round3-pairing"):
            raise ValueError("Supervised status requires exact bound owner cohort")
        status_context=(args.supervisor_status_fd,args.foundation,{
            "staff-service":args.staff,"registration-service":args.reg,"website-service":args.website,"owner-service":args.owner_service})
    wake_context=None
    if getattr(args,"supervisor_wake_fd",None) is not None:
        if owner_binding is None or cohort_name not in ("round2-wake","round2-department","round2-role","round3-pairing") or status_context is None or args.supervisor_wake_fd==args.supervisor_status_fd:
            raise ValueError("Distinct supervised wake context requires exact new bound owner cohort")
        wake_context=(args.supervisor_wake_fd,args.foundation,status_context[2])
    if not 60<=args.lifetime<=900:raise ValueError("Test lifetime must be 60–900 seconds.")
    if args.self_test:
        if sys.flags.optimize:raise ValueError("Account self-test requires enabled assertions.")
        if args.bind or args.client or args.output or args.tiles:raise ValueError("Self-test uses loopback only.")
        binding=("127.0.0.1",("127.0.0.1",),args.lifetime,True)
    else:
        if args.windows_paired_probe or args.android_jar or args.android_paired_probe or not args.bind or not args.client or args.output is None or not sys.stdin.isatty() or not sys.stdout.isatty():
            raise ValueError("Explicit private bind/client allowlist, new output and interactive local terminal required.")
        loopback=selected and args.bind=="127.0.0.1" and tuple(args.client)==("127.0.0.1",)
        binding=(args.bind,tuple(args.client),args.lifetime,loopback)
    attendance=cohort_name in ("round2-attendance","round2-wake","round2-department","round2-role","round3-pairing")
    identity=cohort_name in ("round2-identity","round2-level0","round2-attendance","round2-wake","round2-department","round2-role","round3-pairing")
    current=cohort_name!="legacy"
    cohort=pairing_cohort if cohort_name=="round3-pairing" else role_cohort if cohort_name=="round2-role" else department_cohort if cohort_name=="round2-department" else wake_cohort if cohort_name=="round2-wake" else attendance_cohort if attendance else identity_cohort if identity else round2_cohort
    foundation=cohort.FOUNDATION if current else FOUNDATION
    providers=cohort.PROVIDERS if current else PINNED
    owner_digest=(cohort.LEVEL0_OWNER if cohort_name in ("round2-level0","round2-attendance","round2-wake","round2-department","round2-role","round3-pairing") else cohort.OWNER) if current else OWNER_SERVICE
    if reviewed is not None:
        foundation=reviewed["foundation"]
        providers={name:reviewed["providers"][name]["sha256"] for name in ("staff","reg","website")}
        owner_digest=reviewed["providers"]["owner-service"]["sha256"]
    promotion=(args.promotion_baseline,args.promotion_baseline_key,args.promotion_candidate,args.promotion_candidate_key)
    level0=None
    if any(promotion) or args.owner_candidate_inventory is not None:
        if not identity or owner_binding is None or not all(promotion) or (not args.self_test and args.owner_candidate_inventory is None) or (args.self_test and args.owner_candidate_inventory is not None):
            raise ValueError("Explicit current test-only Level 0 release and approved device inputs required.")
        level0=tuple(p.absolute() for p in promotion)+(args.owner_candidate_inventory,)
    with TemporaryDirectory(prefix="lfc-account-bench-") as temp:
        work=Path(temp);root=work/"providers";root.mkdir(mode=0o700)
        candidate=work/"foundation";candidate.mkdir(mode=0o700)
        for name,digest in foundation.items():stage(args.foundation/name,digest,candidate/name)
        staged_artifacts={}
        for name,digest in providers.items():
            filename=reviewed["providers"][name]["name"] if recovery_selected else name+".pyz"
            path=stage(getattr(args,name),(digest,WEBSITE_ROUND2) if name=="website" and not current else digest,work/filename)
            staged_artifacts[name]=path;sys.path.insert(0,str(path))
        if args.owner_service is not None and not selected:
            path=stage(args.owner_service,owner_digest,work/"owner.pyz");sys.path.insert(0,str(path))
            from importlib.resources import files
            from lfc_owner.consume_pin import parse_pin,verify_pin
            verify_pin(candidate,parse_pin(files("lfc_owner").joinpath("foundation-pin.json").read_bytes(),"LFC-Thor-Master-Control-Panel"))
        website_enabled=current or sha256(staged_artifacts["website"].read_bytes()).hexdigest()==WEBSITE_ROUND2
        local_attendee=False;local_staff=False
        if reviewed is not None:
            # Enable only exact separately reviewed owning account contract cohorts.
            # Earlier or future unknown artifact versions keep pairing only.
            from native_bench.local_attendee_pin import eligible
            local_attendee=eligible(reviewed)
            from native_bench.local_staff_pin import eligible as staff_eligible
            local_staff=staff_eligible(reviewed)
        if selected:
            if recovery_selected:
                from native_bench.selected_recovery_credentials import eligible as recovery_eligible,open_recovery_credentials
                open_context=open_recovery_credentials;selected_fd=recovery_fd
            else:
                if not local_staff or not local_attendee:raise ValueError("Exact selected local account contracts required")
                from native_bench.selected_credentials import open_selected_credentials
                open_context=open_selected_credentials
            from website.bootstrap import verified_foundation
            from native_bench.selected_account_providers import build_selected_accounts
            from native_bench.selected_account_terminal import selected_menu
            with verified_foundation(candidate) as (_,assets):
                if recovery_selected and not recovery_eligible(reviewed):raise ValueError("Exact selected recovery account contracts required")
                if onsite_browser or private_browser:
                    from native_bench.selected_browser import eligible as browser_eligible
                    if not browser_eligible(reviewed,private=private_browser,recovery=recovery_selected):raise ValueError("Exact reviewed selected Website browser required")
                stores=open_context(selected_fd,args.foundation,{"staff":args.staff,"reg":args.reg,
                    "website":args.website,"owner-service":args.owner_service})
                if prepare_selected:
                    print("Prepare or resume a synthetic free training event in the selected TEST databases.",flush=True)
                    if input("Type SELECTED-TEST to continue: ")!="SELECTED-TEST":return
                recovery_artifacts={name:staged_artifacts[name] for name in ("staff","reg")} if recovery_selected else None
                with build_selected_accounts(root,stores,binding,prepare=prepare_selected,browser_assets=assets if onsite_browser or private_browser else None,private_browser=private_browser,recovery_artifacts=recovery_artifacts,
                        recovery_website_artifact=staged_artifacts["website"] if recovery_selected and (onsite_browser or private_browser) else None) as state:
                    if selected_tiles:
                        from native_bench.selected_account_tiles import run_selected_tiles
                        run_selected_tiles(state["gateway"],args.output.absolute(),state.get("browser"),data_status=state["data_status"])
                    else:selected_menu(state["gateway"],args.output.absolute(),state["staff_training"],browser=state.get("browser"),data_status=state["data_status"])
            return
        with build_providers(root,candidate,args.lifetime,account_binding=binding,owner_binding=owner_binding,public_website=website_enabled,round2_hr=current,hr_identity=identity,level0_config=level0,status_context=status_context,attendance=attendance,wake_context=wake_context,wake_cohort=cohort_name in ("round2-wake","round2-department","round2-role","round3-pairing"),department_cohort=cohort_name in ("round2-department","round2-role","round3-pairing"),role_cohort=cohort_name in ("round2-role","round3-pairing"),local_attendee=local_attendee,local_staff=local_staff,staff_self_test=args.self_test) as state:
            state["pairing_cohort"]=cohort_name=="round3-pairing"
            if reviewed is not None:state["reviewed_provider_versions"]={name:row["version"] for name,row in reviewed["providers"].items()}
            if args.self_test:
                from native_bench.account_selftest import verify_gateway
                verify_gateway(state,root,windows_probe=args.windows_paired_probe,android_jar=args.android_jar,android_probe=args.android_paired_probe)
                from native_bench.account_tiles import verify_tiles
                verify_tiles(state["gateway"])
                if "public_website_origin" in state:
                    from native_bench.website_selftest import verify_website
                    verify_website(state)
                if "owner_gateway" in state:
                    from native_bench.owner_account_selftest import verify_owner
                    verify_owner(state)
                if local_attendee:
                    from native_bench.local_attendee_selftest import verify_local_attendee
                    verify_local_attendee(state,root)
                if local_staff:
                    from native_bench.local_staff_selftest import verify_local_staff
                    verify_local_staff(state,root)
            elif args.tiles:
                from native_bench.account_tiles import run_tiles
                export_trust(state["gateway"],args.output.absolute(),state.get("public_website_origin"));run_tiles(state["gateway"],state.get("public_website_origin"))
            else:menu(state["gateway"],args.output.absolute(),state.get("owner_gateway"),state.get("public_website_origin"),state.get("staff_training"))

if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    for name in ("foundation","staff","reg","website"):p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--cohort",choices=("legacy","round2","round2-identity","round2-level0","round2-attendance","round2-wake","round2-department","round2-role","round3-pairing","round3-reviewed-pairing"),default="legacy",help="Explicit exact development cohort; legacy default preserves original kit.")
    p.add_argument("--self-test",action="store_true");p.add_argument("--windows-paired-probe",type=Path,help="Optional local compiled C++ probe; self-test only.");p.add_argument("--android-jar",type=Path);p.add_argument("--android-paired-probe",type=Path);p.add_argument("--tiles",action="store_true",help="Onsite literal-loopback browser tiles instead of SSH menu.");p.add_argument("--bind");p.add_argument("--client",action="append",default=[])
    p.add_argument("--output",type=Path);p.add_argument("--lifetime",type=int,default=900)
    p.add_argument("--reviewed-manifest-sha256");p.add_argument("--reviewed-key-hex");p.add_argument("--reviewed-host-platform")
    p.add_argument("--owner-service",type=Path);p.add_argument("--owner-bind-ipv6");p.add_argument("--owner-inventory",type=Path)
    p.add_argument("--owner-candidate-inventory",type=Path)
    p.add_argument("--selected-context-fd",type=int,help="Inherited sealed selected TEST credential context only.")
    p.add_argument("--selected-recovery-context-fd",type=int,help="Inherited distinct sealed v3 selected TEST recovery context only.")
    p.add_argument("--prepare-selected-training",action="store_true",help="Explicitly prepare selected synthetic free training scope.")
    p.add_argument("--onsite-browser",action="store_true",help="Separate exact selected loopback-only attendee browser.")
    p.add_argument("--private-browser",action="store_true",help="Selected exact Website35 account browser on the same explicit private peer allowlist.")
    p.add_argument("--selected-tiles",action="store_true",help="Selected session literal-loopback status/stop tiles, no Staff enrollment or role changes.")
    p.add_argument("--supervisor-status-fd",type=int,help="Inherited sealed local supervisor context only.")
    p.add_argument("--supervisor-wake-fd",type=int,help="Distinct inherited purpose-sealed wake context only.")
    for option in ("promotion-baseline","promotion-baseline-key","promotion-candidate","promotion-candidate-key"):p.add_argument("--"+option,type=Path)
    arguments=p.parse_args()
    try:run(arguments)
    except KeyboardInterrupt:pass
    except (ValueError,OSError):
        if arguments.selected_context_fd is None:raise
        print("Selected TEST account session unavailable. Check exact generation evidence and local training preparation.",file=sys.stderr,flush=True)
        raise SystemExit(2) from None
