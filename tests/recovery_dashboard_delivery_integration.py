"""Actual literal-loopback dashboard -> typed signed cache -> inert recovery.

Only the approved channel listing/artifacts and CI reader are disposable fixtures;
the HTTP handler, profile/plan validation, command parser and migration are real.
"""
from pathlib import Path
from contextlib import redirect_stdout
from io import StringIO
from subprocess import CompletedProcess,run as subprocess_run
from threading import Thread
from unittest.mock import patch
from urllib.parse import urlencode
from http.client import HTTPConnection
import json,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"tests")]
from selected_credentials_integration import run,denied
from bench_profile import load_profile,profile_digest
from profile_dashboard import Dashboard,ProfileController
import profile_dashboard,connected_bench_supervisor as cli
from bench_update.ci_evidence import digest
from bench_update.persistent_runtime import private_read
from test_ci_gate import Reader


def dashboard_stage(s,profile_path,p256_path,expected,target_sha):
    p=load_profile(profile_path)
    path=s.root/"dashboard-recovery-review.json"
    data={"schema_version":1,"profile":"test","operator_profile_sha256":profile_digest(profile_path),
          "trusted_native_p256_key":str(p256_path),"trusted_native_p256_key_sha256":digest(p256_path.read_bytes()),
          "current_manifest_sha256":expected,"candidate_manifest_sha256":target_sha}
    raw=json.dumps(data).encode();path.write_bytes(raw);path.chmod(0o600)
    pin=digest(raw)
    denied(lambda:ProfileController(profile_path,p,recovery_plan_path=path))
    denied(lambda:ProfileController(profile_path,p,recovery_plan_path=path,recovery_plan_sha="0"*64))
    for bad in ({**data,"profile":"production"},{**data,"operator_profile_sha256":"0"*64},
                {**data,"trusted_native_p256_key_sha256":"0"*64},{**data,"current_manifest_sha256":target_sha},
                {**data,"shell":"test"}):
        b=json.dumps(bad).encode();path.write_bytes(b)
        denied(lambda:ProfileController(profile_path,p,recovery_plan_path=path,recovery_plan_sha=digest(b)))
    path.write_bytes(raw)
    profile_raw=profile_path.read_bytes()
    image=private_read(s.host,"state.json",8192)
    generations=set((s.host/"generations").iterdir())
    c=ProfileController(profile_path,p,recovery_plan_path=path,recovery_plan_sha=pin)
    modes=[];result=None
    def invoke(args,**kw):
        nonlocal result
        i=args.index(str(ROOT/"scripts/connected_bench_supervisor.py"))
        mode=next((m for m in ("recovery-cache-preview","recovery-cache-stage") if m in args),None)
        if mode is None:return subprocess_run(args,**kw)
        modes.append(mode);buf=StringIO()
        with patch.object(sys,"argv",args[i:]),redirect_stdout(buf),patch.object(cli,"GitHubReleaseSource",return_value=s.source),patch.object(cli,"ReadOnlyActions",return_value=Reader()):
            rc=cli.main()
        out=buf.getvalue().encode()
        if rc==0 and mode=="recovery-cache-stage":result=json.loads(out)
        return CompletedProcess(args,rc,stdout=out,stderr=b"")
    with Dashboard(c) as server,patch.object(profile_dashboard,"run",side_effect=invoke):
        t=Thread(target=server.serve_forever,daemon=True);t.start()
        cookie=None
        def http(path="/",form=None,override=None):
            h=dict(override or {})
            if cookie:h.setdefault("Cookie",cookie)
            if form is not None:
                h.setdefault("Origin",server.origin);h.setdefault("Content-Type","application/x-www-form-urlencoded")
            conn=HTTPConnection("127.0.0.1",server.server_port,timeout=330)
            try:
                conn.request("GET" if form is None else "POST",path,None if form is None else urlencode(form),h)
                r=conn.getresponse();return r.status,r.read().decode(),dict(r.getheaders())
            finally:conn.close()
        def post(action,**fields):
            return http("/action",{"action":action,"csrf":server.access.csrf,**fields})[0]
        try:
            assert "Review recovery update" not in http()[1]
            assert post("recovery-review")==403
            status,_,h=http("/signin",{"code":server.access.code});assert status==303
            cookie=h["Set-Cookie"].split(";",1)[0]
            assert "Review recovery update" in http()[1]
            assert http("/action",{"action":"recovery-review","csrf":server.access.csrf},{"Origin":"http://wrong.invalid"})[0]==403
            assert post("recovery-review",csrf="wrong")==403
            assert post("recovery-confirm")==303 and modes==[]
            assert post("recovery-review")==303
            page=http()[1]
            assert all(x in page for x in (expected,target_sha,"Stage reviewed TEST recovery"))
            assert str(s.root) not in page and str(p256_path) not in page and s.evidence not in page
            assert private_read(s.host,"state.json",8192)==image and set((s.host/"generations").iterdir())==generations
            # Exact plan changed after preview; no stage command may run.
            path.write_bytes(raw+b" ")
            assert post("recovery-confirm")==303 and modes==["recovery-cache-preview"]
            assert "not confirmed" in http()[1] and "Stage reviewed TEST recovery" not in http()[1]
            path.write_bytes(raw)
            assert post("recovery-review")==303
            assert post("recovery-confirm",candidate="x")==403
            csrf=server.access.csrf
            assert post("recovery-confirm")==303
            assert post("recovery-confirm",csrf=csrf)==403
            page=http()[1]
            assert result and result["generation_evidence_sha256"] in page and "No activation" in page
            assert post("recovery-confirm")==303
            assert modes==["recovery-cache-preview","recovery-cache-preview","recovery-cache-stage"]
            assert private_read(s.host,"state.json",8192)==image
            assert profile_path.read_bytes()==profile_raw and path.read_bytes()==raw
            assert post("signout")==303 and result["generation_evidence_sha256"] not in http()[1]
        finally:server.shutdown();t.join(5)
    print("PASS: actual local HTTP recovery review, exact plan/profile, auth/CSRF/origin, tamper denial, stage only and replay denial",flush=True)
    return result


if __name__=="__main__":
    from recovery_watcher_integration import witness
    old,anchor,current,target=map(lambda x:Path(x).resolve(),sys.argv[1:])
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
        post_reopen=lambda s,epoch:witness(s,epoch,target,via_cache=True,via_profile_delivery=True,via_dashboard_delivery=dashboard_stage))
