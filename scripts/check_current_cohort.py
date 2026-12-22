"""Re-run current development cohort compatibility from clean exact consumer sources.

Only temporary test-fixture expected artifact hashes/migration numbers are
retargeted to the signed cohort. Runtime source, checked-in pins, contract byte
comparisons and build artifacts stay unchanged; no deployment or actual user data.
"""
from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from time import time
import os,re,shutil,subprocess,sys,tempfile
from build import ROOT
from lfc_foundation.ecosystem.manifest import verify_release,verify_artifacts,verify_compatibility,MAX_MANIFEST
from lfc_foundation.release.artifacts import read_artifact

REVISIONS={"website":"f9769b3e53da88b7a6d15883b4e566a6f7336daf","windows":"eeffd25048c61e86cdb48b13ff72fe997af432c2",
           "android":"b47fef07737cdc0ab21110d751d4fd438467be99","staff":"74b597d63590f774fb79ee3ed4f4291f64f6da33","reg":"5c5db32af3bca54e14401e4255a6f16e8a1774f8"}

def run(args):
    release=args.release.absolute();raw=read_artifact(release,"manifest.json",MAX_MANIFEST)
    data=verify_release(raw,read_artifact(release,"manifest.ed25519",64),args.trusted_test_public_key.read_bytes(),channel="development-test",host_platform="linux-x86_64-cpython312",clock=time)
    verify_compatibility(read_artifact(release,"compatibility.json",MAX_MANIFEST),data);verify_artifacts(release,data)
    rows={r["id"]:r for r in data["artifacts"]}
    if rows["staff-service"]["source_commit"]!=REVISIONS["staff"] or rows["registration-service"]["source_commit"]!=REVISIONS["reg"]:raise ValueError("This exact cohort check requires reviewed dev.20 providers")
    hashes={"staff":rows["staff-service"]["sha256"],"reg":rows["registration-service"]["sha256"]}
    args.logs.mkdir(parents=True,exist_ok=False);logs=args.logs.absolute()
    with tempfile.TemporaryDirectory(prefix="lfc-cohort-verify-") as temp:
        root=Path(temp)
        for label,revision in REVISIONS.items():
            source=getattr(args,label).absolute()
            if subprocess.check_output(["git","rev-parse","HEAD"],cwd=source,text=True).strip()!=revision or subprocess.check_output(["git","status","--porcelain"],cwd=source).strip():
                raise ValueError("Clean exact reviewed source required: "+label)
            dest=root/label;shutil.copytree(source,dest,ignore=shutil.ignore_patterns(".git","__pycache__","dist"))
            for p in (dest/"tests").glob("*.py"):
                text=p.read_text();old=text
                for name in ("staff","reg"):
                    text=re.sub(r'(sha256\('+name+r'_package\.read_bytes\(\)\)\.hexdigest\(\)==)(?:pin|staff_pin|reg_pin)\["artifact_sha256"\]',lambda m:m.group(1)+repr(hashes[name]),text)
                if label=="android" and p.name in ("staff_api.py","attendee_api.py"):
                    text=text.replace('assert sha256(package.read_bytes()).hexdigest()==pin["artifact_sha256"]','assert sha256(package.read_bytes()).hexdigest()==('+repr(hashes["staff"])+' if package==staff else '+repr(hashes["reg"])+')')
                if label=="staff" and p.name=="offline.py":
                    text=text.replace('if sha256(raw).hexdigest()!=pin["artifact_sha256"]','if sha256(raw).hexdigest()!='+repr(hashes["reg"])).replace('self.assertEqual(sha256(reg_package.read_bytes()).hexdigest(),desk_pin["artifact_sha256"])','self.assertEqual(sha256(reg_package.read_bytes()).hexdigest(),'+repr(hashes["reg"])+')')
                if label=="reg" and p.name=="payments.py":text=text.replace('if sha256(raw).hexdigest()!=pin["artifact_sha256"]','if sha256(raw).hexdigest()!='+repr(hashes["staff"]))
                if label=="website" and p.name=="registration_views.py":text=text.replace('migrate(self.reg)["applied"],[1,2,3,4,5,6,7,8,9,10]','migrate(self.reg)["applied"],[1,2,3,4,5,6,7,8,9,10,11,12]')
                if text!=old:p.write_text(text)
            if label=="website":
                p=dest/"scripts/demo.py";s=p.read_text().replace('sha256(staff.read_bytes()).hexdigest()!=pin["artifact_sha256"]','sha256(staff.read_bytes()).hexdigest()!='+repr(hashes["staff"])).replace('sha256(reg.read_bytes()).hexdigest()!=regpin["artifact_sha256"]','sha256(reg.read_bytes()).hexdigest()!='+repr(hashes["reg"]));p.write_text(s)
        # Put each exact Foundation pair into an independent candidate directory.
        legacy=root/"foundation-legacy";legacy.mkdir();current=root/"foundation-current";current.mkdir()
        for prefix,dest in (("foundation-legacy",legacy),("foundation",current)):
            for suffix in ("core","shared"):
                path=release/rows[prefix+"-"+suffix]["name"];shutil.copyfile(path,dest/path.name)
        staff=release/rows["staff-service"]["name"];reg=release/rows["registration-service"]["name"];web=release/rows["website-service"]["name"]
        groups={
            "website":[("registration_views.py",legacy,staff,reg),("console_views.py",legacy,staff,reg),("editorial.py",legacy,staff),("staff_views.py",legacy,staff),("media.py",legacy,staff),("browser_stack.py",legacy,staff,reg,args.chrome.absolute())],
            "windows":[("console_api.py",legacy,staff,reg),("offline_api.py",legacy,staff,reg),("session_api.py",legacy,staff)],
            "android":[("staff_api.py",legacy,staff,reg),("attendee_api.py",legacy,staff,reg),("public_api.py",legacy,staff),("website_content.py",legacy,staff,web)],
            "staff":[("offline.py",current,reg,"--native"),("offline.py",current,reg)],
            "reg":[("payments.py",current,staff)]}
        env=os.environ.copy();env["LFC_ZXING_CORE_JAR"]=str(args.decoder.absolute())
        def group(label):
            with (logs/(label+".log")).open("w") as stream:
                for file,*values in groups[label]:
                    subprocess.run([sys.executable,"tests/"+file,*map(str,values)],cwd=root/label,env=env,stdout=stream,stderr=subprocess.STDOUT,check=True,timeout=180)
            return label
        with ThreadPoolExecutor(max_workers=4) as pool:
            for finished in pool.map(group,groups):print(finished,"exact reviewed cohort test suite passed")
    print("Current exact provider integration passed; test harness only, no deployment.")


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    for name in ("release","trusted-test-public-key","website","windows","android","staff","reg","chrome","decoder","logs"):p.add_argument("--"+name,type=Path,required=True)
    run(p.parse_args())
