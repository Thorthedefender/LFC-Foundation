"""Rebuild and rerun only the portable Round 4 fixture suites from pinned inputs.

Supply seven explicit source roots and optionally a separate Foundation test root.
No repository checkout, network request, installation, real credentials, host
operation or deployment. This is local fixture evidence, not device acceptance.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
COHORTS = {"original": "round4-cohort", "2026-12-29": "round4-cohort-20261229",
           "2026-12-29-pm": "round4-cohort-20261229-pm",
           "2026-12-29-evening": "round4-cohort-20261229-evening",
           "2026-12-30-native": "round4-cohort-20261230-native"}
REPOS = {"foundation": "LFC-Foundation", "master": "LFC-Thor-Master-Control-Panel",
         "staff": "LFC-Staff-System", "reg": "LFC-Reg-System",
         "website": "LFC-Website", "windows": "LFC-Windows", "android": "LFC-Android"}

def stage_inputs(args, destination):
    roots = {}
    total = 0
    for key, repo in REPOS.items():
        source = getattr(args, key).resolve(strict=True)
        target = destination / key
        pin = json.loads((HERE / "fixtures" / COHORTS[args.cohort] / (repo + ".json")).read_text())
        if pin["repository"] != repo:
            raise ValueError("Unexpected repository inventory")
        for name, expected in pin["files"].items():
            parts = Path(name).parts
            if not parts or Path(name).is_absolute() or ".." in parts:
                raise ValueError("Invalid inventory path")
            base = source
            if key == "foundation" and args.foundation_tests and parts[0] in ("tests", "scripts"):
                base = args.foundation_tests.resolve(strict=True)
            inp = base / name
            if inp.resolve(strict=True) != inp or not inp.is_file():
                raise ValueError(f"Nonregular input: {repo}/{name}")
            raw = inp.read_bytes()
            observed = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            if observed != expected:
                raise ValueError(f"Changed input: {repo}/{name}")
            out = target / name
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(raw)
            total += 1
        roots[key] = target
        print(f"{repo} {pin['commit']} {len(pin['files'])} exact files", flush=True)
    print(f"{total} exact source/configuration/test inputs", flush=True)
    return roots

def run(cwd, *cmd, extra_env=None):
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "JAVA_HOME")}
    env.update(HOME=str(cwd), PYTHONDONTWRITEBYTECODE="1")
    env.update(extra_env or {})
    subprocess.run([str(x) for x in cmd], cwd=cwd, env=env, timeout=300, check=True)

def check(roots, build, cohort="original"):
    f,m,s,r,w,d,a = [roots[k] for k in REPOS]
    py = sys.executable
    java = ["java","-m","jdk.compiler/com.sun.tools.javac.Main"]
    cpp = ["g++","-std=c++20","-O0","-ffunction-sections","-fdata-sections"]
    linker = "-Wl,--gc-sections"
    for name, root in (("Staff",s),("Registration",r),("Website",w)):
        print(name, flush=True)
        run(root,py,"-m","unittest","discover","-s","tests","-p","round4_*.py",
            extra_env={"PYTHONPATH":f"{root/'src'}:{f/'src'}"})
    run(w,"node","--experimental-vm-modules","--test","tests/round4_vendor_filter.test.mjs",
        extra_env={"LFC_FOUNDATION_SOURCE":str(f)})
    run(f,py,"-m","unittest","discover","-s","tests","-p","test_bench_snapshot*.py")
    if cohort in ("2026-12-29","2026-12-29-pm"):
        run(f,py,"tests/round4_dashboard_view_time.py")
    for name, args in (("schedule",(f,s,w,a)),("receipt",(f,r,w,a)),
                       ("workboard",(f,s,w,d,a)),("catalog",(f,r,w,a))):
        run(f,py,"tests/round4_"+name+"_projection_integration.py",*args)

    # Staff clients: rebuild only the existing portable fixture entry points.
    for name, units in (("workboard_view",["workboard_workspace","operations","console","json"]),
                        ("shift_directory",["shift_workspace","operations","console","json","program"])):
        exe = build / name
        run(d,*cpp,"-Isrc","tests/round4_"+name+".cpp",
            *["src/api/"+unit+".cpp" for unit in units],linker,"-o",exe)
        run(d,exe,"config/staff-console-v1.json")
    if cohort in ("2026-12-29-evening", "2026-12-30-native"):
        exe = build / "program_directory"
        # This fixture uses the existing read-only ProgramWorkspace entry point.
        units = sorted(p for p in (d / "src/api").glob("*.cpp")
                       if p.name not in ("curl_transport.cpp", "session_controller.cpp"))
        run(d,*cpp,"-Isrc","tests/round4_program_directory.cpp",*units,linker,"-o",exe)
        run(d,exe,"config/staff-console-v1.json")
    mobile = build / "android"
    mobile.mkdir()
    names = ["Round4ShiftDirectoryTest","Round4TicketCatalogTest","Round4ScheduleContentTest","Round4WorkboardContentTest"]
    if cohort in ("2026-12-29-pm", "2026-12-29-evening", "2026-12-30-native"):
        names += ["Round4LaunchUpdateNoticeTest","Round4WalletHistoryTest"]
        run(a,py,"tests/round4_candidate_identity.py")
        run(m,py,"tests/round4_windows_candidate_identity.py")
        run(m,py,"tests/round4_android_candidate_identity.py")
    run(a,*java,"-source","8","-target","8","-sourcepath","src/main/java","-d",mobile,
        *["tests/"+n+".java" for n in names])
    for i,name in enumerate(names):
        prefix = "lfc.android.api." if i < 2 or name in ("Round4LaunchUpdateNoticeTest","Round4WalletHistoryTest") else "lfc.android."
        run(a,"java","-cp",mobile,prefix+name)

    # Master portable read-only renderer calls, never a host or transport probe.
    source = m / "native/windows"
    common = ["api/client.cpp","api/level0.cpp","api/bench_check.cpp","api/operation_journal.cpp",
              "api/presentation.cpp","api/resource_views.cpp","api/json.cpp","api/transport_common.cpp",
              "api/update_status.cpp","api/host_sample.cpp","api/report_view.cpp","api/store_inventory_view.cpp",
              "connector/owner_device_proof.cpp","connector/bound_transport.cpp"]
    portable = build / "owner-portable"
    run(m,*cpp,*[source/x for x in common],source/"api/curl_transport.cpp",
        source/"api/portable_main.cpp",linker,"-lcurl","-o",portable)
    classes = build / "master-java"
    classes.mkdir()
    native = m / "native/android/src"
    run(m,*java,"-source","8","-target","8","-Xlint:all,-options","-Werror","-d",classes,
        *sorted((native/"main/java/lfc/owner/android/api").glob("*.java")),
        *sorted((native/"main/java/lfc/update").glob("*.java")),
        native/"main/java/lfc/bench/BenchProfile.java",native/"main/java/lfc/connector/OwnerDeviceProof.java",
        native/"portable/java/lfc/owner/android/PortableMain.java")
    run(m,py,"tests/round4_update_status_renderer.py",portable,classes)
    for label,jname in (("store_inventory_view","StoreInventoryViewTest"),
                        ("round4_report_view","Round4ReportViewTest"),("round4_summary_view","Round4SummaryViewTest")):
        exe = build / label
        run(m,*cpp,"tests/"+label+"_test.cpp",*[source/x for x in common],linker,"-o",exe)
        run(m,*java,"-cp",classes,"-d",classes,"tests/"+jname+".java")
        if label == "store_inventory_view":
            run(m,exe)
            run(m,"java","-cp",classes,"lfc.owner.android.api."+jname)
        else:
            run(m,py,"tests/"+label+".py",exe,classes)
    print("All selected offline fixture suites passed; actual device/host acceptance not established.",flush=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in REPOS:
        parser.add_argument("--"+key,required=True,type=Path)
    parser.add_argument("--foundation-tests",type=Path)
    parser.add_argument("--cohort",choices=COHORTS,default="original",help="Select an exact historical or current fixture inventory")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="lfc-round4-fixtures-") as tmp:
        base=Path(tmp)
        roots=stage_inputs(args,base/"source")
        build=base/"build"
        build.mkdir()
        check(roots,build,args.cohort)

if __name__ == "__main__":
    main()
