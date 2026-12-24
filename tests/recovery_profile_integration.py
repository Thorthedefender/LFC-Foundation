"""Exact private v2 operator profile, v3 watcher/session/status and dashboard."""
from pathlib import Path
from hashlib import sha256
from unittest.mock import patch
from subprocess import CompletedProcess
import json,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from selected_credentials_integration import run,denied
from recovery_watcher_integration import witness
from stable_test_signing_supervisor_integration import HOST
from bench_update.persistent_runtime import private_read
from bench_profile import load_profile,profile_digest
from benchctl import command
import benchctl,connected_bench_supervisor as cli
from profile_service import plan
from profile_dashboard import ProfileController,render
from test_ci_gate import Reader

def after(s,epoch,selected,eid):
    public=s.public.read_bytes();policy=s.root/"watcher-v3-policy.json"
    value={"schema_version":2,"profile":"test","host_platform":HOST,"bench_root":str(s.root),"baseline":str(s.first),
           "baseline_manifest_sha256":s.first_sha,"trusted_key":str(s.public),"trusted_key_sha256":sha256(public).hexdigest(),
           "tls_cert":str(s.cert),"tls_key":str(s.key),"ci_policy":str(policy),"ci_policy_sha256":sha256(policy.read_bytes()).hexdigest(),
           "migration_evidence_sha256":s.evidence,"recovery_generation_evidence_sha256":eid,
           "session":{"bind":"192.168.250.1","clients":["192.168.250.2"],"lifetime":900,"owner_bind_ipv6":None,"owner_inventory":None,"promotion":None}}
    path=s.root/"recovery-profile.json"
    def write(data):
        path.write_text(json.dumps(data));path.chmod(0o600)
    write(value);profile=load_profile(path);digest=profile_digest(path)
    assert profile.recovery_sha==eid and profile.migration_sha==s.evidence
    denied(lambda:command(profile,"bootstrap",confirm=True))
    reviewed=plan(path,profile)
    assert reviewed.profile_sha256==digest and digest.encode() in reviewed.unit
    watch_args=command(profile,"watch",once=True)
    assert watch_args[watch_args.index("--migration-evidence-sha256")+1]==s.evidence
    assert watch_args[watch_args.index("--recovery-generation-evidence-sha256")+1]==eid
    session=command(profile,"session",selected=True,private_browser=True,output=s.root/"never-created")
    assert session[session.index("--selected-recovery-evidence-sha256")+1]==eid
    assert session[session.index("--selected-credential-evidence-sha256")+1]==s.evidence and "--private-browser" in session
    assert not (s.root/"never-created").exists()
    controller=ProfileController(path,profile)
    info=controller.stores()
    assert info["selected_recovery_generation"] and info["selected_migrated_generation"] and info["read_only"]
    assert not info["live_health_checked"] and not info["activation_authorized"]
    before=private_read(s.host,"state.json",8192)
    with patch.object(controller,"watcher_status",return_value={"process_state":"inactive","boot_enabled":False}):
        page=render(controller,"synthetic-csrf",section="stores").decode("utf-8")
        assert "Exact recovery generation selected" in page and "Independent original credential anchor" in page
        assert str(s.root) not in page and s.evidence not in page and eid not in page
    # Unit plan only; execute the same approved profile watch command via
    # the actual supervisor parser, using synthetic approved channel/CI.
    def local_watch(args,**kwargs):
        script_index=args.index(str(ROOT/"scripts/connected_bench_supervisor.py"))
        with patch.object(cli,"GitHubReleaseSource",return_value=s.source),patch.object(cli,"ReadOnlyActions",return_value=Reader()),patch.object(sys,"argv",args[script_index:]):
            result=cli.main()
        return CompletedProcess(args,result)
    with patch.object(benchctl,"run",side_effect=local_watch):
        assert benchctl.main(["--profile",str(path),"watch","--once","--expected-profile-sha256",digest])==0
    assert private_read(s.host,"state.json",8192)==before
    for wrong in ({**value,"schema_version":1},{**value,"migration_evidence_sha256":None},
                  {**value,"recovery_generation_evidence_sha256":s.evidence}):
        write(wrong);denied(lambda:load_profile(path))
    write({**value,"recovery_generation_evidence_sha256":"0"*64})
    wrong=ProfileController(path,load_profile(path));denied(wrong.stores)
    old={**value,"schema_version":1};old.pop("recovery_generation_evidence_sha256")
    write(old);legacy=load_profile(path)
    assert legacy.recovery_sha is None
    denied(ProfileController(path,legacy).stores)
    write(value);assert private_read(s.host,"state.json",8192)==before
    print("PASS: actual reviewed profile v2 watcher mapping, private selected session command, service plan and local dashboard store status; false/missing evidence denied",flush=True)

if __name__=="__main__":
    old,anchor,current,target=map(lambda x:Path(x).resolve(),sys.argv[1:])
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
        post_reopen=lambda s,epoch:witness(s,epoch,target,after=after,via_cache=True))
