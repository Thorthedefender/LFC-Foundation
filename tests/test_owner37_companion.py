"""Safety of the standard-library companion composer; no external data."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile,ZipInfo
import stat,sys,unittest,warnings
from subprocess import run
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from owner37_companion.compose import (
    archive,checksums,compose_data,verify_base,write_new_tree,
    safe_name,index,BASE_SHA,DEVELOPMENT_SHA,HOST_COMMIT,HOST_TREE,CHANGED,load_payload,
)


class CompanionTests(unittest.TestCase):
    def test_unsafe_and_duplicate_archive_members_denied(self):
        with TemporaryDirectory() as td:
            for i,names in enumerate((["../escape"],["/absolute"],["safe/../escape"],["private-test/state.json"],["ok","ok"])):
                p=Path(td)/f"{i}.zip"
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore",UserWarning)
                    with ZipFile(p,"w") as z:
                        for n in names:z.writestr(n,b"fixture")
                with self.assertRaises(ValueError):archive(p,sha256(p.read_bytes()).hexdigest())
            p=Path(td)/"symlink.zip"
            with ZipFile(p,"w") as z:
                entry=ZipInfo("link");entry.external_attr=(stat.S_IFLNK|0o777)<<16
                z.writestr(entry,b"target")
            with self.assertRaises(ValueError):archive(p,sha256(p.read_bytes()).hexdigest())

    def test_exact_checksum_coverage_and_overlay(self):
        base={"original":(b"a",0o644)}
        base["SHA256SUMS.txt"]=(checksums(base),0o644)
        verify_base(base)
        dev={name:(b"new",0o644) for name in CHANGED}
        result=compose_data(base,dev,{"new-guide":(b"review",0o644)})
        verify_base(result)
        self.assertEqual(result["original"],base["original"])
        self.assertTrue(all(n in result for n in CHANGED))
        for broken in ({**base,"unlisted":(b"b",0o644)},{**base,"original":(b"tampered",0o644)}):
            with self.assertRaises(ValueError):verify_base(broken)
        with self.assertRaises(ValueError):compose_data(base,{},{})

    def test_exclusive_target_and_symlink(self):
        with TemporaryDirectory() as td:
            root=Path(td);target=root/"new";files={"README.txt":(b"verified",0o644),"run.sh":(b"test",0o755)}
            write_new_tree(target,files)
            self.assertEqual((target/"run.sh").stat().st_mode&0o777,0o755)
            with self.assertRaises(ValueError):write_new_tree(target,{"README.txt":(b"overwritten",0o644)})
            self.assertEqual((target/"README.txt").read_bytes(),b"verified")
            link=root/"link";link.symlink_to(target,target_is_directory=True)
            with self.assertRaises(ValueError):write_new_tree(link,files)
            with self.assertRaises(ValueError):write_new_tree(link/"new-inside",files)
            self.assertFalse((target/"new-inside").exists())
            old=root/"earlier-kit";old.mkdir();(old/"HOST-SOURCE.txt").write_text("old");(old/"bench.sh").write_text("old")
            with self.assertRaises(ValueError):write_new_tree(old/"new-inside",files)
            self.assertFalse((old/"new-inside").exists())

    def test_preview_wrapper_only_dispatches_exact_readonly_operation(self):
        with TemporaryDirectory() as td:
            root=Path(td)
            script=root/"owner-successor.sh";script.write_bytes((ROOT/"scripts/owner37_companion/owner-successor.sh").read_bytes())
            (root/"bench.sh").write_text("#!/usr/bin/env bash\nprintf '%s\\n' \"$@\" > args.txt\n")
            good="\n".join(("/independent/public.bin","1"*64,"2"*64,"3"*64,""))
            result=run(["bash",str(script),"preview"],input=good,text=True,capture_output=True)
            self.assertEqual(result.returncode,0)
            args=(root/"args.txt").read_text().splitlines()
            self.assertEqual(args,["--recovery","recovery-owner-successor-preview",
                                   "--trusted-native-p256-key","/independent/public.bin",
                                   "--trusted-native-p256-key-sha256","1"*64,
                                   "--expected-current-manifest-sha256","2"*64,
                                   "--expected-candidate-manifest-sha256","3"*64])
            before=(root/"args.txt").read_bytes()
            bad=run(["bash",str(script),"preview"],input=good.replace("2"*64,"invalid"),text=True,capture_output=True)
            self.assertEqual(bad.returncode,2)
            self.assertEqual((root/"args.txt").read_bytes(),before)

    def test_manifest_exact_host_and_payload(self):
        with TemporaryDirectory() as td:
            root=Path(td);p=root/"ok.txt";p.write_bytes(b"sample")
            expected={"ok.txt":(b"sample",0o644)}
            manifest={"schema_version":1,"base_sha256":BASE_SHA,"development_sha256":DEVELOPMENT_SHA,"host_commit":HOST_COMMIT,
                      "host_tree":HOST_TREE,"overlay":index(expected),"final":index(expected)}
            self.assertEqual(load_payload(root,manifest),expected)
            with self.assertRaises(ValueError):load_payload(root,{**manifest,"host_commit":"0"*40})
            p.write_bytes(b"tamper")
            with self.assertRaises(ValueError):load_payload(root,manifest)


if __name__=="__main__":unittest.main()
