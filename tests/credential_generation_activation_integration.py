"""Actual local signed credential generation activation/restart/rollback/recovery."""
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json,sqlite3,subprocess,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from generation_activation_integration import Scenario,files,manifest_at,state_at
from provision_test_signing import provision_test_signing
from ecosystem_release import assemble,verify
from bench_update.cache import CHANNEL
from bench_update.ci_evidence import prepare,sign,digest
from bench_update.operator_status import _locked
from connected_bench_supervisor import watcher_lock
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.values import encode_canonical
from stable_test_signing_supervisor_integration import HOST
from test_ci_gate import Reader,POLICY

class CredentialScenario(Scenario):
    def stage(self):
        command=[sys.executable,str(ROOT/"scripts/connected_bench_supervisor.py"),"--cache",str(self.cache.root),
                 "--host-root",str(self.host),"--trusted-key",str(self.public),"--trusted-key-sha256",digest(self.public.read_bytes()),
                 "--host-platform",HOST,"credential-migration-preview","--candidate",str(self.second),
                 "--expected-current-manifest-sha256",self.first_sha,"--expected-candidate-manifest-sha256",self.second_sha]
        preview=json.loads(subprocess.run(command,check=True,capture_output=True,text=True,timeout=90).stdout)
        command[command.index("credential-migration-preview")]="credential-migration-stage"
        report=json.loads(subprocess.run([*command,"--expected-source-state-sha256",preview["source_state_sha256"],
                                          "--confirm-test-generation"],check=True,capture_output=True,text=True,timeout=120).stdout)
        self.evidence=report["staged_generation"]["generation_evidence_sha256"]
        self.generation=self.host/"generations"/report["staged_generation"]["generation_id"]
        self.staged_files=[self.generation/"generation-evidence.json",self.generation/"backup-key.bin",
                           self.generation/"runtime-marker.json",self.generation/"test-config.json",
                           *(self.generation/s/(s+".sqlite3") for s in ("staff","reg","website"))]
        from generation_activation_integration import exact_hashes
        self.staged_before=exact_hashes(self.staged_files)
        self.assert_original();assert (self.host/"state.json").read_bytes()==self.state1

    def assert_previous(self,supervisor,runtime):
        state=state_at(self.host)
        assert state["current"].startswith("r-0000000001-") and state["highwater"]==2
        assert not state["blocked"] and state["pending"] is None
        active=getattr(runtime.diagnostic,"active",runtime.diagnostic)
        assert active.root==self.original
        with supervisor.session_release() as committed:
            assert manifest_at(committed)==self.first_sha and runtime.health(committed)
        self.assert_original()

    def success(self,third,third_payload):
        from bench_update.generation_status import generation_status
        original=generation_status(self.host,self.cache.root,self.cache.key,HOST,include_store_inventory=True)
        assert original['stores']['staff']['latest_migration']==16 and original['stores']['reg']['latest_migration']==13
        assert not original['selected_migrated_generation'] and original['read_only']
        self.assert_original();assert (self.host/'state.json').read_bytes()==self.state1
        reader=Reader()
        with watcher_lock(self.host):
            runtime,supervisor=self.build(self.evidence,reader)
            try:
                sig=self.source.files["ci-evidence.ed25519"]
                self.source.files["ci-evidence.ed25519"]=bytes([sig[0]^1])+sig[1:]
                assert supervisor.tick()==("ci-denied",None) and not reader.calls
                self.assert_staged();assert (self.host/"state.json").read_bytes()==self.state1
                self.source.files["ci-evidence.ed25519"]=sig
                reader.results["jobs"][1]["conclusion"]="failure"
                assert supervisor.tick()==("ci-denied",None)
                self.assert_staged();assert (self.host/"state.json").read_bytes()==self.state1
                reader.results["jobs"][1]["conclusion"]="success"
                outcome,report=supervisor.tick()
                assert outcome=="activated" and report["current"]["sequence"]==2,(outcome,report)
                assert runtime.diagnostic.active.root==self.generation
                with supervisor.session_release() as current:
                    assert manifest_at(current)==self.second_sha and runtime.health(current)
                self.assert_original();self.assert_staged();self.assert_rows()
                with _locked(self.host/"connected-session.lock"),_locked(self.host/"update.lock"):
                    with closing(sqlite3.connect(self.generation/"staff"/"staff.sqlite3")) as db:
                        db.execute("UPDATE organizations SET name=? WHERE id=?",("Synthetic committed credential write",self.org));db.commit()
                    runtime.prepare(current)
                self.assert_original();assert any((self.generation/"backups").iterdir())
            finally:runtime.stop()
        committed_raw=(self.host/"state.json").read_bytes()
        # The actual committed target cannot reopen from the old source when
        # evidence is absent or incorrect, even after legitimate new writes.
        with watcher_lock(self.host):
            try:self.build(None)
            except ReleaseError:pass
            else:raise AssertionError("Missing generation evidence accepted")
            runtime,supervisor=self.build("0"*64)
            try:
                assert supervisor.tick()[0]=="manual-recovery-required"
                assert runtime.diagnostic.active is None
            finally:runtime.stop()
        assert (self.host/"state.json").read_bytes()==committed_raw;self.assert_original()
        # Actual generation-status is read-only and points to committed target.
        from bench_update.generation_status import generation_status
        result=generation_status(self.host,self.cache.root,self.cache.key,HOST,self.evidence)
        assert result["selected_migrated_generation"] and result["generation_anchor_manifest_sha256"]==self.second_sha
        assert not result["activation_authorized"] and not result["live_health_checked"]
        from generation_activation_integration import exact_hashes
        current_files=[self.generation/n/(n+".sqlite3") for n in ("staff","reg","website")]
        before=exact_hashes(current_files)
        detailed=generation_status(self.host,self.cache.root,self.cache.key,HOST,self.evidence,include_store_inventory=True)
        assert detailed["stores"]["staff"]["latest_migration"]==18 and detailed["stores"]["reg"]["latest_migration"]==13
        assert detailed["selected_store_continuity_sha256"]==result["selected_store_continuity_sha256"]
        assert exact_hashes(current_files)==before and (self.host/"state.json").read_bytes()==committed_raw
        print("PASS: exact original and selected v2 owning store inventory; bytes and active journal unchanged",flush=True)
        try:generation_status(self.host,self.cache.root,self.cache.key,HOST)
        except ReleaseError:pass
        else:raise AssertionError("Missing committed generation proof accepted")
        # Actual terminal watch parser/entrypoint, only fabricated transport/CI.
        import connected_bench_supervisor as cli
        policy_file=self.root/"policy.json";policy_file.write_bytes(self.policy);policy_file.chmod(0o600)
        argv=[str(ROOT/"scripts/connected_bench_supervisor.py"),"--cache",str(self.cache.root),"--host-root",str(self.host),
              "--trusted-key",str(self.public),"--trusted-key-sha256",digest(self.public.read_bytes()),"--host-platform",HOST,
              "watch","--runtime",str(self.original),"--baseline",str(self.first),"--cert",str(self.cert),"--key",str(self.key),
              "--ci-policy",str(policy_file),"--ci-policy-sha256",digest(self.policy),"--migration-evidence-sha256",self.evidence,"--once"]
        with patch.object(cli,"GitHubReleaseSource",return_value=self.source),patch.object(cli,"ReadOnlyActions",return_value=Reader()),patch.object(sys,"argv",argv):
            assert cli.main()==0
        self.assert_original();assert (self.host/"state.json").read_bytes()==committed_raw
        with watcher_lock(self.host):
            runtime,supervisor=self.build(self.evidence)
            try:
                assert supervisor.tick()[0]=="current"
                assert runtime.diagnostic.active.root==self.generation
                with closing(sqlite3.connect(self.generation/"staff"/"staff.sqlite3")) as db:
                    assert db.execute("SELECT name FROM organizations WHERE id=?",(self.org,)).fetchone()==("Synthetic committed credential write",)
                # A historical downgrade must not switch roots, even after
                # reviewed same-schema successors are supported.
                saved=runtime.diagnostic.active._state()
                self.source.files=dict(third_payload)
                outcome,report=supervisor.tick()
                assert outcome=="rollback-verified" and report["current"]["sequence"]==2,(outcome,report)
                assert runtime.diagnostic.active.root==self.generation and runtime.diagnostic.active.continuity(saved)
                assert supervisor.tick()[0]=="replay-denied";self.assert_original()
            finally:runtime.stop()
        print("PASS: credential stage CI denial, journal commit, committed writes/backup, missing/wrong evidence, actual restart, later unreviewed sequence rollback to selected generation.",flush=True)


def run(old_recipe,new_recipe,scenario_filter=None):
    with TemporaryDirectory(prefix="lfc-credential-generation-activation-",dir="/tmp") as td:
        root=Path(td);private=root/"keys";pins=provision_test_signing(private,confirm_test_only=True)
        public,p256=private/"release-ed25519.pub",private/"native-p256.pub"
        ed_key,p_key=private/"release-ed25519.seed",private/"native-p256.scalar"
        opts={"test_ed25519_key":ed_key,"test_ed25519_public_sha256":pins["ed25519_public_sha256"],
              "test_p256_key":p_key,"test_p256_public_sha256":pins["p256_public_sha256"]}
        first,second,third=(root/f"sequence{i}" for i in (1,2,3))
        for seq,recipe,directory in ((1,old_recipe,first),(2,new_recipe,second),(3,old_recipe,third)):
            assemble(recipe,directory,CHANNEL,HOST,seq,**opts)
            verify(directory,public,CHANNEL,HOST,require_native_receipts=True,p256_key=p256,require_p256=True)
        policy=encode_canonical(POLICY)
        def approved(directory,label):
            manifest=manifest_at(directory);review=root/f"review-{label}";signed=root/f"signed-{label}"
            common=(directory,HOST,public.read_bytes(),pins["ed25519_public_sha256"],policy,digest(policy),manifest,manifest,True)
            evidence=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),review)
            sign(*common,review,digest(evidence),ed_key,Reader(),signed)
            return {**files(directory),**files(signed)}
        second_payload,third_payload=approved(second,"2"),approved(third,"3")
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-credential-activation","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600)
        def scenario(label):return CredentialScenario(root/label,first,second,public,cert,key,second_payload)
        if scenario_filter in (None,"success"):scenario("success").success(third,third_payload)
        if scenario_filter in (None,"missing-review"):scenario("missing-review").failure(None)
        if scenario_filter in (None,"failed-health"):
            failed=scenario("failed-health");failed.failure(failed.evidence,True)
        if scenario_filter in (None,"crash"):scenario("crash").crash()
        print("Selected signed credential generation scenarios passed; no external GitHub Actions.")

if __name__=="__main__":run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve(),sys.argv[3] if len(sys.argv)>3 else None)
