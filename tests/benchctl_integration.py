"""Actual local operator profile/CLI bootstrap, status and migrated generation."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing
import json,sqlite3,subprocess,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from bench_profile import load_profile
from benchctl import command
from generation_activation_integration import Scenario,files,manifest_at,HOST
from provision_test_signing import provision_test_signing
from ecosystem_release import assemble,verify
from bench_update.cache import CHANNEL
from bench_update.ci_evidence import prepare,sign,digest
from bench_update.operator_status import _locked
from connected_bench_supervisor import watcher_lock
from lfc_foundation.values import encode_canonical
from test_ci_gate import Reader,POLICY


def run(old_recipe,new_recipe):
    with TemporaryDirectory(prefix="lfc-benchctl-test-",dir="/tmp") as td:
        root=Path(td);private=root/"keys"
        pins=provision_test_signing(private,confirm_test_only=True)
        public=private/"release-ed25519.pub";p256=private/"native-p256.pub"
        ed_key=private/"release-ed25519.seed";p_key=private/"native-p256.scalar"
        opts={"test_ed25519_key":ed_key,"test_ed25519_public_sha256":pins["ed25519_public_sha256"],
              "test_p256_key":p_key,"test_p256_public_sha256":pins["p256_public_sha256"]}
        releases={};payloads={};policy=encode_canonical(POLICY)
        for number in (1,2,3):
            release=root/f"seq-{number}";releases[number]=release
            assemble(old_recipe if number==1 else new_recipe,release,CHANNEL,HOST,number,**opts)
            verify(release,public,CHANNEL,HOST,require_native_receipts=True,p256_key=p256,require_p256=True)
            if number==1:continue
            rd=root/f"review-{number}";signed=root/f"signed-{number}";sha=manifest_at(release)
            common=(release,HOST,public.read_bytes(),pins["ed25519_public_sha256"],policy,digest(policy),sha,sha,True)
            evidence=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),rd)
            sign(*common,rd,digest(evidence),ed_key,Reader(),signed)
            payloads[number]={**files(release),**files(signed)}
        cert,key=root/"tls-cert.pem",root/"tls-key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256",
            "-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-profile",
            "-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600)
        bench=root/"bench";bench.mkdir(mode=0o700)
        profile=root/"profile.json"
        value={"schema_version":1,"profile":"test","host_platform":HOST,"bench_root":str(bench),
               "baseline":str(releases[1]),"baseline_manifest_sha256":manifest_at(releases[1]),
               "trusted_key":str(public),"trusted_key_sha256":digest(public.read_bytes()),
               "tls_cert":str(cert),"tls_key":str(key),"ci_policy":None,"ci_policy_sha256":None,
               "migration_evidence_sha256":None,
               "session":{"bind":"192.168.1.143","clients":["192.168.1.195","192.168.1.65"],
                          "lifetime":900,"owner_bind_ipv6":None,"owner_inventory":None,"promotion":None}}
        def save():
            profile.write_text(json.dumps(value,indent=2));profile.chmod(0o600)
        def cli(*args,ok=True):
            result=subprocess.run([sys.executable,str(ROOT/"scripts/operator/benchctl.py"),"--profile",str(profile),*args],
                                  capture_output=True,text=True,timeout=180)
            if ok:
                assert result.returncode==0,(args,result.stderr,result.stdout)
                return json.loads(result.stdout)
            assert result.returncode==2,(args,result.stderr,result.stdout)
            return result
        save();check=cli("profile-check")
        assert check["status"]=="verified-local-profile" and not check["ci_policy_configured"] and not check["deployment_authorized"]
        # Fail before any host/cache/runtime or session directory creation.
        assert not any(bench.iterdir())
        cli("watch","--once",ok=False);cli("bootstrap",ok=False)
        assert not any(bench.iterdir())
        valid=profile.read_bytes();profile.chmod(0o644);cli("profile-check",ok=False)
        profile.chmod(0o600);profile.write_bytes(valid)
        loop=root/"loop";loop.symlink_to(loop)
        value["baseline"]=str(loop);save()
        denied=cli("profile-check",ok=False)
        assert "Traceback" not in denied.stderr and str(loop) not in denied.stderr
        value["baseline"]=str(releases[1]);save()
        profile.write_text(valid.decode().replace('"schema_version": 1','"schema_version": 1, "schema_version": 1'))
        cli("profile-check",ok=False);profile.write_bytes(valid)
        value["trusted_key_sha256"]="0"*64;save();cli("profile-check",ok=False)
        value["trusted_key_sha256"]=digest(public.read_bytes())
        value["session"]["clients"]=["8.8.8.8"];save();cli("profile-check",ok=False)
        value["session"]["clients"]=[f"192.168.1.{n}" for n in range(2,11)];save();cli("profile-check",ok=False)
        value["session"]["clients"]=["192.168.1.195","192.168.1.65"];save()
        assert not any(bench.iterdir())
        # Watch carries the independently reviewed original baseline hash,
        # and direct watcher rejects a mismatched hash before starting.
        policy_path=root/"policy.json";policy_path.write_bytes(policy);policy_path.chmod(0o600)
        value["ci_policy"]=str(policy_path);value["ci_policy_sha256"]=digest(policy);save()
        plan=command(load_profile(profile),"watch",once=True)
        idx=plan.index("--expected-baseline-manifest-sha256")+1
        assert plan[idx]==manifest_at(releases[1])
        plan[idx]="0"*64
        denied=subprocess.run(plan,capture_output=True,text=True,timeout=30)
        assert denied.returncode==2 and not (bench/"runtime").exists() and not (bench/"host"/"state.json").exists()
        value["ci_policy"]=None;value["ci_policy_sha256"]=None;save()
        # Fixed typed session modes only, no actual LAN or device.
        parsed=load_profile(profile)
        output=bench/"sessions"/"new"
        ordinary=command(parsed,"session",output=output)
        tiles=command(parsed,"session",tiles=True,output=output)
        assert "--tiles" not in ordinary and "--tiles" in tiles and "--owner-inventory" not in tiles
        inventory=root/"owner-inventory.json";inventory.write_text("{}");inventory.chmod(0o600)
        value["session"]["owner_bind_ipv6"]="fd00::143";value["session"]["owner_inventory"]=str(inventory);save()
        master=command(load_profile(profile),"session",master=True,output=output)
        assert "--owner-bind-ipv6" in master and "--owner-inventory" in master and "--tiles" not in master
        value["session"]["owner_bind_ipv6"]=None;value["session"]["owner_inventory"]=None;save()
        # Exact bootstrap from actual terminal entrypoint, new private roots.
        result=cli("bootstrap","--confirm-new-test-host")
        assert result["result"]=="activated"
        state_before=(bench/"host"/"state.json").read_bytes()
        cli("bootstrap","--confirm-new-test-host",ok=False)
        assert (bench/"host"/"state.json").read_bytes()==state_before
        status=cli("status");assert status["journal"]["current"]["sequence"]==1
        status=cli("generation-status");assert not status["selected_migrated_generation"] and not status["live_health_checked"]
        assert status["current_manifest_sha256"]==manifest_at(releases[1]) and status["read_only"]
        with _locked(bench/"host"/"connected-session.lock"):
            cli("generation-status",ok=False)
        print("PASS actual profile validation and CLI signed new-host bootstrap/status, explicit confirmation and repeat/busy/private/pin/public-IP denial; fixed terminal/tile/Master plans.",flush=True)
        # Verify selected and linked generations via actual profile entrypoint.
        scenario=Scenario(root/"migrated",releases[1],releases[2],public,cert,key,payloads[2])
        value["bench_root"]=str(scenario.root)
        value["migration_evidence_sha256"]=scenario.evidence
        save()
        with watcher_lock(scenario.host):
            runtime,supervisor=scenario.build(scenario.evidence)
            try:
                assert supervisor.tick()[0]=="activated"
                scenario.source.files=dict(payloads[3]);assert supervisor.tick()[0]=="activated"
                with _locked(scenario.host/"connected-session.lock"),_locked(scenario.host/"update.lock"):
                    with closing(sqlite3.connect(scenario.generation/"staff"/"staff.sqlite3")) as conn:
                        conn.execute("UPDATE organizations SET name=? WHERE id=?",("Synthetic linked profile write",scenario.org));conn.commit()
                continuity=runtime.diagnostic.active._state()
            finally:runtime.stop()
        status=cli("generation-status")
        assert status["selected_migrated_generation"] and status["current_sequence"]==3
        assert status["generation_anchor_manifest_sha256"]==manifest_at(releases[2])
        assert status["current_manifest_sha256"]==manifest_at(releases[3])
        assert status["selected_store_continuity_sha256"]==continuity and not status["live_health_checked"]
        before=(scenario.host/"state.json").read_bytes()
        value["migration_evidence_sha256"]=None;save();cli("generation-status",ok=False)
        value["migration_evidence_sha256"]="0"*64;save();cli("generation-status",ok=False)
        value["migration_evidence_sha256"]=scenario.evidence;save()
        assert cli("generation-status")["selected_store_continuity_sha256"]==continuity
        assert (scenario.host/"state.json").read_bytes()==before;scenario.assert_original()
        # Actual wrapper parser + watch entrypoint with already signed local
        # test release source and read-only dummy CI metadata. The fixed
        # subprocess dispatch is substituted only to prevent any external I/O.
        import benchctl as wrapper
        import connected_bench_supervisor as supervisor_cli
        from unittest.mock import patch
        value["ci_policy"]=str(policy_path);value["ci_policy_sha256"]=digest(policy);save()
        def local_run(argv,**kwargs):
            assert argv[2]==str(ROOT/"scripts/connected_bench_supervisor.py")
            with patch.object(sys,"argv",argv[2:]):
                return subprocess.CompletedProcess(argv,supervisor_cli.main())
        with patch.object(wrapper,"run",side_effect=local_run),patch.object(supervisor_cli,"GitHubReleaseSource",return_value=scenario.source),patch.object(supervisor_cli,"ReadOnlyActions",return_value=Reader()):
            assert wrapper.main(["--profile",str(profile),"watch","--once"])==0
        assert (scenario.host/"state.json").read_bytes()==before;scenario.assert_original()
        print("PASS actual generation-status follows exact committed linked release and original anchor, verifies live-store data read-only; wrong/missing evidence denied and exact profile watch current with local approved CI. No paths/keys/data reported. Zero Actions.",flush=True)


if __name__=="__main__":
    if len(sys.argv)!=3:raise SystemExit("usage: benchctl_integration.py OLD_RECIPE NEW_RECIPE")
    run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute())
