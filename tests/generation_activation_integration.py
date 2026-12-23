"""Actual local TEST signer, CI gate, generation commit, restart and crash recovery."""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import multiprocessing
import os
import signal
import sqlite3
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from provision_test_signing import provision_test_signing
from ecosystem_release import assemble,verify
from bench_update.cache import GitHubBenchCache,CHANNEL
from bench_update.ci_evidence import prepare,sign,digest
from bench_update.connected_runtime import ConnectedBenchRuntime
from bench_update.generation_validation import verify_committed_generation
from bench_update.local_bootstrap import initialize_local
from bench_update.operator_status import _locked
from bench_update.persistent_runtime import PersistentDiagnosticRuntime
from bench_update.supervisor import BenchSupervisor
from connected_bench_supervisor import host_binding,watcher_lock,select_diagnostic_runtime
from lfc_foundation.ecosystem.manifest import ReleaseError,parse_release
from lfc_foundation.values import encode_canonical,new_id
from test_ci_gate import Reader,POLICY
from test_github_bench_release import Source
from local_bootstrap_integration import Offline

HOST="linux-x86_64-cpython312"


def files(directory):
    return {p.name:p.read_bytes() for p in directory.iterdir() if p.is_file()}


def exact_hashes(paths):
    return {path:sha256(path.read_bytes()).hexdigest() for path in paths}


def manifest_at(path):
    return digest((path/"manifest.json").read_bytes())


def state_at(host):
    return json.loads((host/"state.json").read_bytes())


class Scenario:
    def __init__(self,root,first,second,public,cert,key,source):
        self.root=root;root.mkdir(mode=0o700)
        self.first,self.second=first,second
        self.first_sha,self.second_sha=manifest_at(first),manifest_at(second)
        self.public,self.cert,self.key=public,cert,key
        self.host,self.original=root/"host",root/"runtime"
        self.cache=GitHubBenchCache(root/"cache",Offline(),public.read_bytes(),HOST)
        outcome,status=initialize_local(self.cache,first,self.first_sha,digest(public.read_bytes()),
                                       self.host,self.original,cert,key)
        assert outcome=="activated" and status["current"]["sequence"]==1
        self.original_rows()
        self.protected=[self.host/"host-binding.json",self.original/"runtime-marker.json",
                        self.original/"backup-key.bin",self.original/"test-config.json",
                        *(self.original/store/(store+".sqlite3") for store in ("staff","reg","website"))]
        self.before=exact_hashes(self.protected)
        self.state1=(self.host/"state.json").read_bytes()
        self.source=Source(dict(source))
        self.cache.source=self.source
        self.policy=encode_canonical(POLICY)
        self.stage()
    def original_rows(self):
        self.org,self.event,self.page=new_id(),new_id(),new_id()
        rows=(("staff","INSERT INTO organizations(id,name) VALUES(?,?)",(self.org,"Synthetic generation witness")),
              ("reg","INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",(self.event,self.org,"Synthetic generation witness",
               "2030-01-01T00:00:00.000Z","2030-01-02T00:00:00.000Z","published",1,"1.0.0","2026-12-23T00:00:00.000Z")),
              ("website","INSERT INTO editorial_pages VALUES(?,?,?,?,?,?)",(self.page,self.org,self.event,"generation-witness",1,None)))
        for store,sql,params in rows:
            with closing(sqlite3.connect(self.original/store/(store+".sqlite3"))) as conn:
                conn.execute(sql,params);conn.commit()
    def stage(self):
        command=[sys.executable,str(ROOT/"scripts/connected_bench_supervisor.py"),
                 "--cache",str(self.cache.root),"--host-root",str(self.host),"--trusted-key",str(self.public),
                 "--trusted-key-sha256",digest(self.public.read_bytes()),"--host-platform",HOST,
                 "migration-preview","--candidate",str(self.second),
                 "--expected-current-manifest-sha256",self.first_sha,"--expected-candidate-manifest-sha256",self.second_sha]
        preview=json.loads(subprocess.run(command,check=True,capture_output=True,text=True,timeout=90).stdout)
        command[command.index("migration-preview")]="migration-stage"
        report=json.loads(subprocess.run([*command,"--expected-source-state-sha256",preview["source_state_sha256"],
                                          "--confirm-test-generation"],check=True,capture_output=True,text=True,timeout=120).stdout)
        self.evidence=report["staged_generation"]["generation_evidence_sha256"]
        self.generation=self.host/"generations"/report["staged_generation"]["generation_id"]
        self.staged_files=[self.generation/"generation-evidence.json",self.generation/"backup-key.bin",
                           self.generation/"runtime-marker.json",self.generation/"test-config.json",
                           *(self.generation/store/(store+".sqlite3") for store in ("staff","reg","website"))]
        self.staged_before=exact_hashes(self.staged_files)
        self.assert_original();assert (self.host/"state.json").read_bytes()==self.state1
    def assert_original(self):
        assert exact_hashes(self.protected)==self.before
    def assert_staged(self):
        assert exact_hashes(self.staged_files)==self.staged_before
    def build(self,evidence,reader=None):
        binding=host_binding(self.cache,self.host,runtime=self.original,baseline=self.first)
        original=PersistentDiagnosticRuntime(self.original,self.cert,self.key,self.first,binding,allow_fresh=False)
        selected=select_diagnostic_runtime(original,self.cache,self.host,self.first,evidence)
        runtime=ConnectedBenchRuntime(selected,self.cache.key,HOST)
        return runtime,BenchSupervisor(self.cache,self.policy,reader or Reader(),self.host,runtime,self.cert,self.key)
    def assert_rows(self):
        for store,sql,parameter,value in (
            ("staff","SELECT name FROM organizations WHERE id=?",self.org,"Synthetic generation witness"),
            ("reg","SELECT label FROM event_refs WHERE event_id=?",self.event,"Synthetic generation witness"),
            ("website","SELECT slug FROM editorial_pages WHERE id=?",self.page,"generation-witness")):
            with closing(sqlite3.connect((self.generation/store/(store+".sqlite3")).as_uri()+"?mode=ro",uri=True)) as conn:
                assert conn.execute(sql,(parameter,)).fetchone()==(value,)
    def assert_previous(self,supervisor,runtime):
        state=state_at(self.host)
        assert state["current"].startswith("r-0000000001-") and state["highwater"]==2
        assert not state["blocked"] and state["pending"] is None
        assert runtime.diagnostic.active.root==self.original
        with supervisor.session_release() as committed:
            assert manifest_at(committed)==self.first_sha and runtime.health(committed)
        self.assert_original()
    def success(self,third,third_payload):
        # Existing-only constructor refuses missing or empty roots before
        # config, backup directory or key creation.
        binding=host_binding(self.cache,self.host,runtime=self.original,baseline=self.first)
        missing=self.root/"missing-runtime"
        empty=self.root/"empty-runtime";empty.mkdir(mode=0o700)
        for path in (missing,empty):
            try:PersistentDiagnosticRuntime(path,self.cert,self.key,self.second,binding,allow_fresh=False)
            except (OSError,ReleaseError):pass
            else:raise AssertionError("Missing/empty generation initialized")
        assert not missing.exists() and not any(empty.iterdir())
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
                # Post-commit legitimate test writes and encrypted backup of
                # selected generation, never the retained original.
                with _locked(self.host/"connected-session.lock"),_locked(self.host/"update.lock"):
                    with closing(sqlite3.connect(self.generation/"staff"/"staff.sqlite3")) as conn:
                        conn.execute("UPDATE organizations SET name=? WHERE id=?",("Synthetic committed write",self.org));conn.commit()
                    runtime.prepare(current)
                self.assert_original()
                assert any((self.generation/"backups").iterdir())
            finally:runtime.stop()
        committed_raw=(self.host/"state.json").read_bytes()
        # Independent evidence required on restart: neither a missing flag nor
        # incorrect review may fall back to old data. No journal mutation.
        for wrong in (None,"0"*64):
            with watcher_lock(self.host):
                runtime,supervisor=self.build(wrong)
                try:
                    assert supervisor.tick()[0]=="manual-recovery-required"
                    assert runtime.diagnostic.active is None and (self.host/"state.json").read_bytes()==committed_raw
                finally:runtime.stop()
        # Exercise the actual terminal watch parser/entrypoint with the
        # existing local test source and read-only fake CI metadata, not
        # external network or GitHub Actions.
        import connected_bench_supervisor as cli
        policy_file=self.root/"policy.json";policy_file.write_bytes(self.policy)
        argv=[str(ROOT/"scripts/connected_bench_supervisor.py"),"--cache",str(self.cache.root),
              "--host-root",str(self.host),"--trusted-key",str(self.public),
              "--trusted-key-sha256",digest(self.public.read_bytes()),"--host-platform",HOST,
              "watch","--runtime",str(self.original),"--baseline",str(self.first),"--cert",str(self.cert),
              "--key",str(self.key),"--ci-policy",str(policy_file),"--ci-policy-sha256",digest(self.policy),
              "--migration-evidence-sha256",self.evidence,"--once"]
        with patch.object(cli,"GitHubReleaseSource",return_value=self.source),patch.object(cli,"ReadOnlyActions",return_value=Reader()),patch.object(sys,"argv",argv):
            assert cli.main()==0
        self.assert_original();assert (self.host/"state.json").read_bytes()==committed_raw
        with watcher_lock(self.host):
            runtime,supervisor=self.build(self.evidence)
            try:
                assert supervisor.tick()[0]=="current"
                assert runtime.diagnostic.active.root==self.generation
                with closing(sqlite3.connect(self.generation/"staff"/"staff.sqlite3")) as conn:
                    assert conn.execute("SELECT name FROM organizations WHERE id=?",(self.org,)).fetchone()==("Synthetic committed write",)
                # Later unreviewed release is denied; rollback must use the
                # already committed migrated generation, not the original.
                saved=runtime.diagnostic.active._state()
                self.source.files=dict(third_payload)
                outcome,report=supervisor.tick()
                assert outcome=="rollback-verified" and report["current"]["sequence"]==2,(outcome,report)
                assert runtime.diagnostic.active.root==self.generation and runtime.diagnostic.active.continuity(saved)
                assert supervisor.tick()[0]=="replay-denied"
                self.assert_original()
            finally:runtime.stop()
        print("PASS: actual failed/tampered CI denies selection; reviewed generation commits; persistent writes/backup survive restart; missing/wrong evidence and later unreviewed release never fall back.",flush=True)
    def failure(self,evidence_or_none,fail_after_start=False):
        with watcher_lock(self.host):
            runtime,supervisor=self.build(evidence_or_none)
            try:
                if fail_after_start:
                    original_activate=PersistentDiagnosticRuntime.activate
                    def fail(runtime,release):
                        original_activate(runtime,release)
                        if runtime.root==self.generation:
                            raise ReleaseError("Injected fixture readiness failure after target starts")
                    with patch.object(PersistentDiagnosticRuntime,"activate",fail):
                        outcome,report=supervisor.tick()
                else:outcome,report=supervisor.tick()
                assert outcome=="rollback-verified" and report["current"]["sequence"]==1,(outcome,report)
                self.assert_previous(supervisor,runtime);self.assert_staged()
                assert supervisor.tick()[0]=="replay-denied"
            finally:runtime.stop()
        print("PASS: "+("actual target post-start failure" if fail_after_start else "generation without review")+" rolls back exact previous, consumes candidate, retains source and staged copies.",flush=True)
    def crash(self):
        # Fork only a synthetic watcher, then kill that exact process after
        # actual target health and continuity, before journal commit.
        context=multiprocessing.get_context("fork")
        parent,child=context.Pipe(duplex=False)
        def worker():
            parent.close()
            with watcher_lock(self.host):
                runtime,supervisor=self.build(self.evidence)
                selected=runtime.diagnostic
                check=selected.continuity
                def interrupt(expected):
                    valid=check(expected)
                    assert valid and selected.pending_generation
                    assert selected.active.root==self.generation
                    child.send([p.pid for p,_ in selected.active.processes.values()])
                    while True:time.sleep(1)
                selected.continuity=interrupt
                supervisor.tick()
        process=context.Process(target=worker)
        process.start();child.close()
        try:
            if not parent.poll(180):
                raise AssertionError("Synthetic watcher never reached pending target health")
            pids=parent.recv()
            assert len(pids)==4
            pending=state_at(self.host)
            assert pending["current"].startswith("r-0000000001-") and pending["pending"] is not None
            os.kill(process.pid,signal.SIGKILL);process.join(10)
            assert process.exitcode==-signal.SIGKILL
            def still_running(pid):
                try:
                    return Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].strip().split()[0]!="Z"
                except FileNotFoundError:return False
            deadline=time.monotonic()+15
            while any(still_running(pid) for pid in pids) and time.monotonic()<deadline:time.sleep(.1)
            assert not any(still_running(pid) for pid in pids)
        finally:
            if process.is_alive():process.kill();process.join(10)
            parent.close()
        self.assert_original();self.assert_staged()
        # Recovery must occur before remote CI/source access, even absent the
        # migration review flag. Only previous journal current is selected.
        self.cache.source=Offline()
        reader=Reader()
        with watcher_lock(self.host):
            runtime,supervisor=self.build(None,reader)
            try:
                outcome,report=supervisor.tick()
                assert outcome=="rollback-verified" and report["current"]["sequence"]==1,(outcome,report)
                assert not reader.calls
                self.assert_previous(supervisor,runtime);self.assert_staged()
            finally:runtime.stop()
        print("PASS: SIGKILL during real pending target health; all four child diagnostics stopped, offline restart restores untouched previous generation without CI.",flush=True)


def run(old_recipe,new_recipe,scenario_filter=None):
    with TemporaryDirectory(prefix="lfc-generation-activation-",dir="/tmp") as td:
        root=Path(td);private=root/"keys"
        pins=provision_test_signing(private,confirm_test_only=True)
        public=private/"release-ed25519.pub";p256=private/"native-p256.pub"
        ed_key=private/"release-ed25519.seed";p_key=private/"native-p256.scalar"
        opts={"test_ed25519_key":ed_key,"test_ed25519_public_sha256":pins["ed25519_public_sha256"],
              "test_p256_key":p_key,"test_p256_public_sha256":pins["p256_public_sha256"]}
        first,second,third=(root/f"sequence{i}" for i in (1,2,3))
        for sequence,recipe,directory in ((1,old_recipe,first),(2,new_recipe,second),(3,old_recipe,third)):
            assemble(recipe,directory,CHANNEL,HOST,sequence,**opts)
            verify(directory,public,CHANNEL,HOST,require_native_receipts=True,p256_key=p256,require_p256=True)
        policy=encode_canonical(POLICY)
        def approved(directory,label):
            manifest=manifest_at(directory);review=root/f"review-{label}";signed=root/f"signed-{label}"
            common=(directory,HOST,public.read_bytes(),pins["ed25519_public_sha256"],policy,digest(policy),manifest,manifest,True)
            evidence=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),review)
            sign(*common,review,digest(evidence),ed_key,Reader(),signed)
            return {**files(directory),**files(signed)}
        second_payload,third_payload=approved(second,"2"),approved(third,"3")
        cert,key=root/"tls-cert.pem",root/"tls-key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256",
            "-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-generation-test",
            "-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600)
        def scenario(label):return Scenario(root/label,first,second,public,cert,key,second_payload)
        if scenario_filter in (None,"success"):scenario("success").success(third,third_payload)
        if scenario_filter in (None,"missing-review"):scenario("missing-review").failure(None)
        if scenario_filter in (None,"failed-health"):
            failed=scenario("failed-health");failed.failure(failed.evidence,True)
        if scenario_filter in (None,"crash"):scenario("crash").crash()
        print("Selected actual TEST-only generation scenarios passed; no GitHub Actions.",flush=True)


if __name__=="__main__":
    if len(sys.argv) not in (3,4) or (len(sys.argv)==4 and sys.argv[3] not in ("success","missing-review","failed-health","crash")):
        raise SystemExit("usage: generation_activation_integration.py OLD_RECIPE NEW_RECIPE [success|missing-review|failed-health|crash]")
    run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute(),sys.argv[3] if len(sys.argv)==4 else None)
