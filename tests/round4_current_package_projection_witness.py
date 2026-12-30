"""Run existing synthetic projection fixtures using exact unsigned local packages.

Never starts a server, makes a network request, uses real accounts, signs,
installs, or admits a provider. The native clients are portable display probes.
"""
import argparse
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
PINS = {
    "foundation": ("lfc_foundation", "b3e72c21090a9852e17a48b9a8ca8f65694b5616e54a7134ebee353ef0babfe1", 430826),
    "staff": ("staff_system", "49923d45257ab102d89b7ab21c4ce9057bbee61334e724280e3f026502808a69", 449929),
    "registration": ("reg_system", "db7d1a9f0000a0d2a0e8c037b07ec2dd55ac14f12858c62e107cf40d167be856", 340548),
    "website": ("website", "5bac2e08ac22b9532a03af8386cc3b5d545a7567763196635aa0b16b90edf383", 402958),
}
COHORTS = {
    "20261229": HERE / "fixtures" / "round4-current-package-projections-20261229",
    "20261230": HERE / "fixtures" / "round4-current-package-projections-20261230",
    "20261230-native": HERE / "fixtures" / "round4-current-package-projections-20261230-native",
}
ROOTS = {"fixture": "LFC-Foundation", "windows": "LFC-Windows", "android": "LFC-Android"}


def prepare(args, root):
    # Stage only pinned exact regular source fixture inputs and artifacts.
    packages = {}
    for name, (module, digest, size) in PINS.items():
        p = getattr(args, name).absolute()
        if p.resolve(strict=True) != p or not p.is_file():
            raise ValueError("Nonregular package input")
        data = p.read_bytes()
        if len(data) != size or sha256(data).hexdigest() != digest:
            raise ValueError("Package digest or size mismatch: " + name)
        target = root / (name + ".pyz")
        target.write_bytes(data)
        packages[module] = str(target)
    staged = {}
    inventory = COHORTS[args.cohort]
    print("Reviewed source cohort:", args.cohort, flush=True)
    for name, repo in ROOTS.items():
        source = getattr(args, name).resolve(strict=True)
        dest = root / name
        pin = json.loads((inventory / (repo + ".json")).read_text())
        if pin["repository"] != repo:
            raise ValueError("Fixture inventory identity mismatch")
        for rel, digest in pin["files"].items():
            parts = Path(rel).parts
            if not parts or Path(rel).is_absolute() or ".." in parts:
                raise ValueError("Invalid fixture path")
            p = source / rel
            if p.resolve(strict=True) != p or not p.is_file():
                raise ValueError("Nonregular fixture input")
            raw = p.read_bytes()
            if sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() != digest:
                raise ValueError("Changed fixture file: " + repo + "/" + rel)
            out = dest / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(raw)
        staged[name] = dest
        print(repo, len(pin["files"]), "exact fixture inputs", flush=True)
    return packages, staged


def run(args):
    with TemporaryDirectory(prefix="lfc-round4-package-projections-") as temp:
        root = Path(temp)
        modules, staged = prepare(args, root)
        unused = root / "empty"
        unused.mkdir()
        # Exact module origin checks in the same interpreter as each witness;
        # the existing scripts get empty Python source roots, not substitutions.
        launcher = (
            "import importlib,json,runpy,sys;"
            "pins=json.loads(sys.argv.pop(1));"
            "mods={n:importlib.import_module(n) for n in pins};"
            "assert all(mods[n].__file__.startswith(p+'/') for n,p in pins.items());"
            "print('Exact package imports verified',flush=True);"
            "script=sys.argv.pop(1);sys.argv[0]=script;"
            "runpy.run_path(script,run_name='__main__')"
        )
        env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "JAVA_HOME")}
        env.update(HOME=str(root), PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=os.pathsep.join(modules.values()))
        for name in ("schedule", "receipt", "workboard", "catalog"):
            fixture = staged["fixture"] / "tests" / ("round4_" + name + "_projection_integration.py")
            argv = [str(unused)] * 3
            if name == "workboard":
                argv.append(str(staged["windows"]))
            argv.append(str(staged["android"]))
            subprocess.run([sys.executable, "-B", "-c", launcher, json.dumps(modules), str(fixture), *argv],
                           cwd=root, env=env, check=True, timeout=180)
        print("All 16 existing package-backed projection fixtures passed; no runtime admission.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cohort", choices=tuple(COHORTS), default="20261229",
                        help="Select an exact reviewed source cohort (historical by default).")
    for name in (*PINS, *ROOTS):
        parser.add_argument("--" + name, required=True, type=Path)
    run(parser.parse_args())
