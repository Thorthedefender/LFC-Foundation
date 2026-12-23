"""Export strictly validated test reports for owner-reviewed GitHub upload; offline only."""
from argparse import ArgumentParser
from pathlib import Path
from build import ROOT
from bench_update.reports import BenchReportLog
from lfc_foundation.ecosystem.engine import write_new, sync_dir
from lfc_foundation.values import encode_canonical

def export(source,destination):
    root=Path(destination).absolute()
    if root.exists() or root.is_symlink():
        raise ValueError("New report export directory required")
    source=Path(source).absolute()
    if not source.is_dir() or source.is_symlink():raise ValueError("Existing protected report directory required")
    records=BenchReportLog(source)._records()
    # Validate everything before creating an output. Export names are generated
    # records only, never arbitrary input names, paths or raw log contents.
    root.mkdir(mode=0o700,parents=False)
    for _,_,path,row in records:
        write_new(root/path.name,encode_canonical(row))
    sync_dir(root)
    return len(records)

if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--reports",required=True,type=Path)
    parser.add_argument("--output",required=True,type=Path)
    args=parser.parse_args()
    print(f"Exported {export(args.reports,args.output)} sanitized test report(s); no remote write.")
