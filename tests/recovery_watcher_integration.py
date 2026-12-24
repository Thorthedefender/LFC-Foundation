"""Actual watcher CLI selection with exact v2/v3 reviewed digests; no hosted Actions."""
from pathlib import Path
from hashlib import sha256
from unittest.mock import patch
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from selected_credentials_integration import run
from generation_activation_integration import manifest_at,files
from stable_test_signing_supervisor_integration import HOST
from bench_update.cache import CHANNEL
from bench_update.operator_status import _ExistingJournal
from bench_update.persistent_runtime import private_read
from bench_update.recovery_migration_preview import preview
from bench_update.recovery_generation_stage import stage
from bench_update.recovery_generation_validation import verify_committed
from bench_update.ci_evidence import prepare,sign,digest
from ecosystem_release import assemble
from test_ci_gate import POLICY,Reader
from lfc_foundation.values import encode_canonical
import connected_bench_supervisor as cli

def witness(s,epoch,recipe,after=None,via_cache=False,via_profile_delivery=False,via_dashboard_delivery=None,before_activate=None,sequence=None):
    parent=s.root.parent;keys=parent/"keys";public=(keys/"release-ed25519.pub").read_bytes();p256=(keys/"native-p256.pub").read_bytes()
    journal=_ExistingJournal(s.host,s.cache.key,HOST,lambda:epoch)
    prior,_=journal._existing(journal.state()["current"]);expected=manifest_at(prior)
    source_files=[s.generation/n/(n+".sqlite3") for n in ("staff","reg","website")]
    before=[sha256(p.read_bytes()).hexdigest() for p in source_files]
    target=parent/"watcher-v3-candidate";seq=journal.state()["highwater"]+1 if sequence is None else sequence
    assert type(seq) is int and seq>journal.state()["highwater"]
    assemble(recipe,target,CHANNEL,HOST,seq,test_ed25519_key=keys/"release-ed25519.seed",
             test_ed25519_public_sha256=digest(public),test_p256_key=keys/"native-p256.scalar",test_p256_public_sha256=digest(p256))
    target_sha=manifest_at(target);policy=encode_canonical(POLICY);review=parent/"watcher-v3-review";signed=parent/"watcher-v3-ci"
    common=(target,HOST,public,digest(public),policy,digest(policy),target_sha,target_sha,True)
    evidence=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),review)
    sign(*common,review,digest(evidence),keys/"release-ed25519.seed",Reader(),signed)
    s.source.files={**files(target),**files(signed)}
    if via_cache:
        from selected_credentials_integration import denied
        from bench_update.recovery_candidate_delivery import preview_cached,stage_cached
        common=(s.host,s.cache,expected,s.evidence,target_sha)
        kwargs=dict(p256=p256,p256_sha=digest(p256),policy=policy,policy_sha=digest(policy),reader=Reader())
        host_before=private_read(s.host,"state.json",8192);cache_before=s.cache.state()
        generations_before=set((s.host/"generations").iterdir())
        denied(lambda:preview_cached(*common[:-1],"0"*64,**kwargs))
        assert s.cache.state()==cache_before
        for asset,alter in (("staff-windows.offer.p256",None),("native-p256-test-public-key.bin",b"0"*65),("ci-evidence.ed25519",b"0"*64)):
            original=s.source.files.pop(asset)
            if alter is not None:s.source.files[asset]=alter
            try:denied(lambda:preview_cached(*common,**kwargs))
            finally:s.source.files[asset]=original
            assert private_read(s.host,"state.json",8192)==host_before and set((s.host/"generations").iterdir())==generations_before
        from contextlib import redirect_stdout
        from io import StringIO
        import json
        policy_path=s.root/"delivery-policy.json";policy_path.write_bytes(policy);policy_path.chmod(0o600)
        base=[str(ROOT/"scripts/connected_bench_supervisor.py"),"--cache",str(s.cache.root),"--host-root",str(s.host),
              "--trusted-key",str(s.public),"--trusted-key-sha256",digest(public),"--host-platform",HOST]
        flags=["--trusted-native-p256-key",str(keys/"native-p256.pub"),"--trusted-native-p256-key-sha256",digest(p256),
               "--ci-policy",str(policy_path),"--ci-policy-sha256",digest(policy),
               "--expected-current-manifest-sha256",expected,"--credential-anchor-evidence-sha256",s.evidence,
               "--expected-candidate-manifest-sha256",target_sha]
        def delivery(command,extra=()):
            buf=StringIO()
            with patch.object(cli,"GitHubReleaseSource",return_value=s.source),patch.object(cli,"ReadOnlyActions",return_value=Reader()),patch.object(sys,"argv",base+[command]+flags+list(extra)),redirect_stdout(buf):
                assert cli.main()==0
            return json.loads(buf.getvalue())
        if via_profile_delivery:
            from subprocess import CompletedProcess
            sys.path.insert(0,str(ROOT/"scripts/operator"))
            import benchctl
            from bench_profile import load_profile
            profile_path=s.root/"pre-recovery-profile.json"
            profile_data={"schema_version":1,"profile":"test","host_platform":HOST,"bench_root":str(s.root),
                "baseline":str(s.first),"baseline_manifest_sha256":s.first_sha,"trusted_key":str(s.public),
                "trusted_key_sha256":digest(public),"tls_cert":str(s.cert),"tls_key":str(s.key),
                "ci_policy":str(policy_path),"ci_policy_sha256":digest(policy),"migration_evidence_sha256":s.evidence,
                "session":{"bind":"192.168.250.1","clients":["192.168.250.2"],"lifetime":900,
                           "owner_bind_ipv6":None,"owner_inventory":None,"promotion":None}}
            profile_path.write_text(json.dumps(profile_data));profile_path.chmod(0o600)
            p=load_profile(profile_path)
            denied(lambda:benchctl.command(p,"recovery-cache-stage",recovery_delivery=(keys/"native-p256.pub",digest(p256),expected,target_sha,"0"*64,False)))
            def delivery(command,extra=()):
                buf=StringIO()
                def invoke(argv,**kw):
                    script=argv.index(str(ROOT/"scripts/connected_bench_supervisor.py"))
                    with patch.object(sys,"argv",argv[script:]):
                        rc=cli.main()
                    return CompletedProcess(argv,rc)
                mode_flags=flags[:4]+flags[8:10]+flags[12:14]
                # The profile supplies the CI policy and original v2 anchor.
                with patch.object(cli,"GitHubReleaseSource",return_value=s.source),patch.object(cli,"ReadOnlyActions",return_value=Reader()),patch.object(benchctl,"run",side_effect=invoke),redirect_stdout(buf):
                    assert benchctl.main(["--profile",str(profile_path),command,*mode_flags,*extra])==0
                return json.loads(buf.getvalue())
        if via_dashboard_delivery is not None:
            assert via_profile_delivery
            denied(lambda:stage_cached(*common,"0"*64,**kwargs,confirm_test_generation=True))
            proof=via_dashboard_delivery(s,profile_path,keys/"native-p256.pub",expected,target_sha)
        else:
            copied=delivery("recovery-cache-preview")
            assert copied["delivery_verified"] and copied["delivery_manifest_sha256"]==target_sha
            assert private_read(s.host,"state.json",8192)==host_before and set((s.host/"generations").iterdir())==generations_before
            denied(lambda:stage_cached(*common,"0"*64,**kwargs,confirm_test_generation=True))
            assert private_read(s.host,"state.json",8192)==host_before and set((s.host/"generations").iterdir())==generations_before
            proof=delivery("recovery-cache-stage",("--expected-source-continuity-sha256",copied["source_continuity_sha256"],"--confirm-test-generation"))
        assert private_read(s.host,"state.json",8192)==host_before
        print("PASS: approved channel fetched complete signed v3 receipt/CI snapshot, wrong/missing evidence and stale continuity denied, reviewed stage only",flush=True)
    else:
        copied=preview(s.host,s.cache.root,s.cache.key,HOST,target,expected,s.evidence)
        proof=stage(s.host,s.cache.root,s.cache.key,HOST,target,expected,s.evidence,target_sha,copied["source_continuity_sha256"],
                    p256=p256,p256_sha=digest(p256),policy=policy,policy_sha=digest(policy),evidence=evidence,
                    evidence_signature=(signed/"ci-evidence.ed25519").read_bytes(),reader=Reader(),confirm_test_generation=True)
    eid=proof["generation_evidence_sha256"]
    exported=before_activate(s,expected,target_sha,eid) if before_activate is not None else None
    policy_file=s.root/"watcher-v3-policy.json";policy_file.write_bytes(policy);policy_file.chmod(0o600)
    argv=[str(ROOT/"scripts/connected_bench_supervisor.py"),"--cache",str(s.cache.root),"--host-root",str(s.host),
          "--trusted-key",str(s.public),"--trusted-key-sha256",digest(public),"--host-platform",HOST,"watch","--once",
          "--runtime",str(s.original),"--baseline",str(s.first),"--expected-baseline-manifest-sha256",s.first_sha,
          "--cert",str(s.cert),"--key",str(s.key),"--ci-policy",str(policy_file),"--ci-policy-sha256",digest(policy)]
    old=["--migration-evidence-sha256",s.evidence];new=["--recovery-generation-evidence-sha256",eid]
    def watch(extra):
        with patch.object(cli,"GitHubReleaseSource",return_value=s.source),patch.object(cli,"ReadOnlyActions",return_value=Reader()),patch.object(sys,"argv",argv+extra):
            return cli.main()
    if exported is None:
        assert watch(old+new)==0
    else:
        # Actual exported profile enters the unchanged typed watcher command.
        from bench_profile import load_profile,profile_digest
        import benchctl
        profile=load_profile(exported)
        assert profile.migration_sha==s.evidence and profile.recovery_sha==eid
        def invoke_profile(args,**kw):
            idx=args.index(str(ROOT/"scripts/connected_bench_supervisor.py"))
            with patch.object(cli,"GitHubReleaseSource",return_value=s.source),patch.object(cli,"ReadOnlyActions",return_value=Reader()),patch.object(sys,"argv",args[idx:]):
                rc=cli.main()
            return CompletedProcess(args,rc)
        with patch.object(benchctl,"run",side_effect=invoke_profile):
            assert benchctl.main(["--profile",str(exported),"watch","--once","--expected-profile-sha256",profile_digest(exported)])==0
    selected,_=journal._existing(journal.state()["current"]);assert manifest_at(selected)==target_sha
    result=verify_committed(s.host,s.cache.root,s.cache.key,HOST,selected,s.evidence,eid)
    assert result["committed"] and result["source_generation"]==s.generation
    raw=private_read(s.host,"state.json",8192)
    for invalid in (old,new,old+["--recovery-generation-evidence-sha256","0"*64]):
        assert watch(invalid)==2
        assert private_read(s.host,"state.json",8192)==raw
    assert watch(old+new)==0
    assert private_read(s.host,"state.json",8192)==raw
    assert [sha256(p.read_bytes()).hexdigest() for p in source_files]==before
    if after is not None:after(s,epoch,selected,eid)
    print("PASS: actual watch CLI with independent v2/v3 evidence activated and restarted; absent/wrong evidence denied without journal or frozen source changes",flush=True)

if __name__=="__main__":
    old,anchor,current,target=map(lambda x:Path(x).resolve(),sys.argv[1:])
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,post_reopen=lambda s,epoch:witness(s,epoch,target))
