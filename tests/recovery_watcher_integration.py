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

def witness(s,epoch,recipe,after=None):
    parent=s.root.parent;keys=parent/"keys";public=(keys/"release-ed25519.pub").read_bytes();p256=(keys/"native-p256.pub").read_bytes()
    journal=_ExistingJournal(s.host,s.cache.key,HOST,lambda:epoch)
    prior,_=journal._existing(journal.state()["current"]);expected=manifest_at(prior)
    source_files=[s.generation/n/(n+".sqlite3") for n in ("staff","reg","website")]
    before=[sha256(p.read_bytes()).hexdigest() for p in source_files]
    target=parent/"watcher-v3-candidate";seq=journal.state()["highwater"]+1
    assemble(recipe,target,CHANNEL,HOST,seq,test_ed25519_key=keys/"release-ed25519.seed",
             test_ed25519_public_sha256=digest(public),test_p256_key=keys/"native-p256.scalar",test_p256_public_sha256=digest(p256))
    target_sha=manifest_at(target);policy=encode_canonical(POLICY);review=parent/"watcher-v3-review";signed=parent/"watcher-v3-ci"
    common=(target,HOST,public,digest(public),policy,digest(policy),target_sha,target_sha,True)
    evidence=prepare(*common,[{"workflow_id":42,"run_id":200,"attempt":1}],Reader(),review)
    sign(*common,review,digest(evidence),keys/"release-ed25519.seed",Reader(),signed)
    copied=preview(s.host,s.cache.root,s.cache.key,HOST,target,expected,s.evidence)
    proof=stage(s.host,s.cache.root,s.cache.key,HOST,target,expected,s.evidence,target_sha,copied["source_continuity_sha256"],
                p256=p256,p256_sha=digest(p256),policy=policy,policy_sha=digest(policy),evidence=evidence,
                evidence_signature=(signed/"ci-evidence.ed25519").read_bytes(),reader=Reader(),confirm_test_generation=True)
    eid=proof["generation_evidence_sha256"]
    s.source.files={**files(target),**files(signed)}
    policy_file=s.root/"watcher-v3-policy.json";policy_file.write_bytes(policy);policy_file.chmod(0o600)
    argv=[str(ROOT/"scripts/connected_bench_supervisor.py"),"--cache",str(s.cache.root),"--host-root",str(s.host),
          "--trusted-key",str(s.public),"--trusted-key-sha256",digest(public),"--host-platform",HOST,"watch","--once",
          "--runtime",str(s.original),"--baseline",str(s.first),"--expected-baseline-manifest-sha256",s.first_sha,
          "--cert",str(s.cert),"--key",str(s.key),"--ci-policy",str(policy_file),"--ci-policy-sha256",digest(policy)]
    old=["--migration-evidence-sha256",s.evidence];new=["--recovery-generation-evidence-sha256",eid]
    def watch(extra):
        with patch.object(cli,"GitHubReleaseSource",return_value=s.source),patch.object(cli,"ReadOnlyActions",return_value=Reader()),patch.object(sys,"argv",argv+extra):
            return cli.main()
    assert watch(old+new)==0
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
