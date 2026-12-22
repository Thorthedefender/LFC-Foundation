"""Separate verified Foundation21 owning Staff/Reg aggregate worker for the disposable fixture."""
from argparse import ArgumentParser
from contextlib import ExitStack
from pathlib import Path
from threading import Thread
from signal import signal,SIGTERM,SIGINT
from time import monotonic,sleep,time
import json,os,shutil,stat
from lfc_owner.bootstrap import verified_foundation

def private_file(path,limit=8192):
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or not 0<info.st_size<=limit:
        raise ValueError("Protected synthetic fixture file required")
    return path.read_bytes()

def run(args):
    root=args.root.absolute();provider=args.provider_root.absolute()
    for path in (root,provider):
        info=path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            raise ValueError("Protected synthetic fixture root required")
    state=json.loads(private_file(provider/"ready.json"))
    with verified_foundation(args.foundation.absolute()),ExitStack() as cleanup:
        from lfc_foundation.config import Config
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority
        from lfc_foundation.permissions import OwnerSummaryAuthority,Grant
        from lfc_foundation.security import TlsServerPolicy,FileSecrets,SecretRef
        from lfc_foundation.values import new_id,parse_id
        from staff_system.integration import ServiceDirectory
        from staff_system.summary import OwnerSummaryProvider as StaffSummary,OwnerSummaryServer as StaffServer
        from reg_system.summary import OwnerSummaryProvider as RegSummary,OwnerSummaryServer as RegServer
        from reg_system.payments import SyntheticRail
        org,event=parse_id(state["org"]),parse_id(state["event"])
        config=Config(profile="test");issuer="https://summary.synthetic.invalid"
        cert=provider/"provider-ca.pem";key=provider/"provider-key.pem";tls=TlsServerPolicy(cert,key)
        def start(server):
            cleanup.enter_context(server);t=Thread(target=server.serve_forever,daemon=True);t.start()
            def stop():server.shutdown();t.join(3)
            cleanup.callback(stop)
            return f"https://127.0.0.1:{server.server_port}"
        def auth_for(name,audience,action):
            trust=TrustPolicy(issuer,audience,"service",max_access_seconds=1800)
            iss=SyntheticAuthority(config,trust);subject,actor=new_id(),new_id()
            proof=iss.issue(subject,action).access
            return OwnerSummaryAuthority(config,name,trust,iss,ServiceDirectory(issuer,subject,actor),(Grant(actor,"service",org,event,action,"allow",int(time())+1800),)),proof
        sa,sp=auth_for("LFC-Staff-System","lfc-staff-owner-summary-api","staff.owner-summary.read")
        ra,rp=auth_for("LFC-Reg-System","lfc-reg-owner-summary-api","reg.owner-summary.read")
        # This Reg-owning test worker shares the existing SYNTHETIC rail; Master receives only read proofs.
        secret=FileSecrets(provider,["rail-test.key"]).resolve(SecretRef("file","rail-test.key"))
        public=(provider/"rail-test.pub").read_bytes()
        if len(public)!=32:raise ValueError("Invalid rail public key")
        rail=SyntheticRail(provider/"rail",secret,profile="test")
        staff=start(StaffServer(StaffSummary(provider/"staff",sa,profile="test"),tls,profile="test"))
        reg=start(RegServer(RegSummary(provider/"reg",ra,rail,public,profile="test"),tls,profile="test"))
        for name,proof in (("staff-proof.txt",sp),("reg-proof.txt",rp)):
            fd=os.open(root/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,"w") as f:f.write(proof)
        shutil.copyfile(cert,root/"provider-ca.pem")
        path=root/"summary.json";fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        config_data={"org_id":org,"event_id":event,"ca_file":"provider-ca.pem","staff_origin":staff,"reg_origin":reg,
                     "staff_proof":"staff-proof.txt","reg_proof":"reg-proof.txt"}
        with os.fdopen(fd,"w") as f:json.dump(config_data,f)
        stopped=False
        def stop(*unused):
            nonlocal stopped;stopped=True
        signal(SIGTERM,stop);signal(SIGINT,stop)
        end=monotonic()+args.lifetime
        while not stopped and monotonic()<end:sleep(.2)
if __name__=="__main__":
    p=ArgumentParser(description=__doc__);p.add_argument("--root",type=Path,required=True);p.add_argument("--provider-root",type=Path,required=True);p.add_argument("--foundation",type=Path,required=True);p.add_argument("--lifetime",type=int,required=True)
    a=p.parse_args()
    if not 60<=a.lifetime<=1200:p.error("Bounded synthetic fixture required")
    run(a)
