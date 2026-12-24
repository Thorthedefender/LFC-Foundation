"""Short reviewed profile commands execute actual approved cache preview/stage."""
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from selected_credentials_integration import run
from recovery_watcher_integration import witness
if __name__=="__main__":
    old,anchor,current,target=map(lambda x:Path(x).resolve(),sys.argv[1:])
    run(old,anchor,current,child_script=ROOT/"tests/selected_native_session_integration.py",step=90,
        post_reopen=lambda s,epoch:witness(s,epoch,target,via_cache=True,via_profile_delivery=True))
