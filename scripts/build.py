"""Build a deterministic, standard-library-only Python zip application."""
from __future__ import annotations

import argparse
from hashlib import sha256
from pathlib import Path
import tempfile
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src"
sys.path.insert(0, str(SOURCE))
from lfc_foundation.version import COMPONENT, VERSION
from lfc_foundation.diagnostics import runtime_supported

ZIP_ENTRY_TIME = (1980, 1, 1, 0, 0, 0)
RUNNER = b"from lfc_foundation.cli import main\nraise SystemExit(main())\n"


def write_entry(archive: zipfile.ZipFile, name: str, payload: bytes) -> None:
    info = zipfile.ZipInfo(name, date_time=ZIP_ENTRY_TIME)
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    info.compress_type = zipfile.ZIP_STORED
    archive.writestr(info, payload)


def build(output_dir: Path) -> tuple[Path, str]:
    if not runtime_supported(sys.version_info):
        raise RuntimeError("Python 3.12+ (major 3) is required.")
    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / f"{COMPONENT}-{VERSION}.pyz"
    package = SOURCE / "lfc_foundation"
    sources = sorted(package.rglob("*.py"))
    if not sources or not (package / "cli.py").is_file():
        raise RuntimeError("Foundation source package is incomplete.")
    with tempfile.TemporaryDirectory(prefix="lfc-build-", dir=output_dir) as temp:
        candidate = Path(temp) / target.name
        with zipfile.ZipFile(candidate, "w") as archive:
            write_entry(archive, "__main__.py", RUNNER)
            for path in sources:
                if path.is_symlink():
                    raise RuntimeError("Source symlinks are not supported.")
                write_entry(archive, path.relative_to(SOURCE).as_posix(), path.read_bytes())
        digest = sha256(candidate.read_bytes()).hexdigest()
        manifest = Path(temp) / (target.name + ".sha256")
        manifest.write_text(f"{digest}  {target.name}\n", encoding="utf-8", newline="\n")
        candidate.replace(target)
        manifest.replace(target.with_name(target.name + ".sha256"))
    return target, digest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    artifact, digest = build(args.output_dir.resolve())
    print(f"{digest}  {artifact}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
