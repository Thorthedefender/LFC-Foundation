"""Locally signed compatible successor chain on already selected credential stores."""
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json,sqlite3,subprocess,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from credential_generation_activation_integration import CredentialScenario
from generation_activation_integration import files,manifest_at,state_at
from provision_test_signing import provision_test_signing
from ecosystem_release import assemble,verify
from bench_update.cache import CHANNEL
from bench_update.ci_evidence import prepare,sign,digest
from bench_update.generation_status import generation_status
from bench_update.operator_status import _locked
from bench_update.persistent_runtime import PersistentDiagnosticRuntime
from connected_bench_supervisor import watcher_lock
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.values import encode_canonical
from stable_test_signing_supervisor_integration import HOST
from test_ci_gate import Reader,POLICY


def run(old_recipe,anchor_recipe,changed_recipe):
    with TemporaryDirectory(prefix="lfc-credential-successors-",dir="/tmp") as td:
        root=Path(td);private=root/"keys";pins=provision_test_signing(private,confirm_test_only=True)
        public,p256=private/"release-ed25519.pub",private/"native-p256.pub"
        ed_key=private/"release-ed25519.seed";p_key=private/"native-p256.scalar"
        opts={"test_ed25519_key":ed_key,"test_ed25519_public_sha256":pins["ed25519_public_sha256"],
              "test_p256_key":p_key,"test_p256_public_sha256":pins["p256_public_sha256"]}
        release=[root/f"sequence{i}" for i in range(1,6)]
        for seq,recipe,directory in zip(range(1,6),(old_recipe,anchor_recipe,anchor_recipe,changed_recipe,changed_recipe),release):
            assemble(recipe,directory,CHANNEL,HOST,seq,**opts)
            verify(directory,public,CHANNEL,HOST,require_native_receipts=True,p256_key=p256,require_p256=True)
        first,anchor,same,changed,fail=release
        policy=encode_canonical(POLICY)
        def approved(directory):
            manifest=manifest_at(directory);review=root/("review-"+directory.name);signed=root/("signed-"+directory.name)
            common=(directory,HOST,public.read_bytes(),pins["ed25519_public_sha256"],policy,digest(policy),manifest,manifest,True)
            evidence=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),review)
            sign(*common,review,digest(evidence),ed_key,Reader(),signed)
            return {**files(directory),**files(signed)}
        data={r.name:approved(r) for r in release[1:]}
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-credential-links","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600)
        s=CredentialScenario(root/"host-fixture",first,anchor,public,cert,key,data[anchor.name])
        with watcher_lock(s.host):
            runtime,supervisor=s.build(s.evidence)
            try:
                outcome,report=supervisor.tick()
                assert outcome=="activated" and report["current"]["sequence"]==2,(outcome,report)
                assert runtime.diagnostic.active.root==s.generation
                with _locked(s.host/"connected-session.lock"),_locked(s.host/"update.lock"):
                    with closing(sqlite3.connect(s.generation/"staff"/"staff.sqlite3")) as db:
                        db.execute("UPDATE organizations SET name=? WHERE id=?",("Credential generation retained write",s.org));db.commit()
                for seq,r in ((3,same),(4,changed)):
                    before=runtime.diagnostic.active._state()
                    s.source.files=dict(data[r.name])
                    outcome,report=supervisor.tick()
                    assert outcome=="activated" and report["current"]["sequence"]==seq,(outcome,report)
                    assert runtime.diagnostic.active.root==s.generation and runtime.diagnostic.active.continuity(before)
                    s.assert_original()
                    with supervisor.session_release() as current:
                        assert manifest_at(current)==manifest_at(r) and runtime.health(current)
                    print("PASS: compatible signed same-store successor sequence",seq,flush=True)
            finally:runtime.stop()
        evidence=s.evidence
        status=generation_status(s.host,s.cache.root,s.cache.key,HOST,evidence)
        assert status["selected_migrated_generation"] and status["current_sequence"]==4
        assert status["generation_anchor_manifest_sha256"]==manifest_at(anchor)
        files_=[x for x in (s.host/"credential-generation-links").iterdir() if x.is_file()]
        assert len(files_)==2
        latest=next(x for x in files_ if x.name.startswith("r-0000000004-"))
        old=latest.read_bytes();altered=json.loads(old);altered["record"]["source_continuity"]="0"*64
        latest.write_bytes(encode_canonical(altered))
        try:generation_status(s.host,s.cache.root,s.cache.key,HOST,evidence)
        except ReleaseError:pass
        else:raise AssertionError("Modified linked record accepted")
        latest.write_bytes(old)
        assert generation_status(s.host,s.cache.root,s.cache.key,HOST,evidence)["current_sequence"]==4
        try:generation_status(s.host,s.cache.root,s.cache.key,HOST)
        except ReleaseError:pass
        else:raise AssertionError("Missing anchor evidence accepted")
        with watcher_lock(s.host):
            runtime,supervisor=s.build(evidence)
            try:
                assert supervisor.tick()[0]=="current"
                assert runtime.diagnostic.active.root==s.generation
                with closing(sqlite3.connect(s.generation/"staff"/"staff.sqlite3")) as db:
                    assert db.execute("SELECT name FROM organizations WHERE id=?",(s.org,)).fetchone()==("Credential generation retained write",)
                saved=runtime.diagnostic.active._state()
                s.source.files=dict(data[fail.name])
                original_activate=PersistentDiagnosticRuntime.activate
                def deny_after_start(runtime,release):
                    original_activate(runtime,release)
                    if manifest_at(release)==manifest_at(fail):
                        raise ReleaseError("Injected post-start compatible candidate failure")
                with patch.object(PersistentDiagnosticRuntime,"activate",deny_after_start):
                    outcome,report=supervisor.tick()
                assert outcome=="rollback-verified" and report["current"]["sequence"]==4,(outcome,report)
                assert runtime.diagnostic.active.root==s.generation and runtime.diagnostic.active.continuity(saved)
                assert supervisor.tick()[0]=="replay-denied";s.assert_original()
            finally:runtime.stop()
        print("PASS: exact HMAC credential links, restart and tamper denial, actual later compatible candidate failure rollback to committed selected generation.",flush=True)

if __name__=="__main__":run(*(Path(x).resolve() for x in sys.argv[1:]))
