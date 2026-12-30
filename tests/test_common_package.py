import os
import runpy
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"workflow/generic"))
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools/package-capture"))
from gbs_package import checked_resources, prepare_config, seed_cache
from package_capture import environment, qemu_args
from provenance import descriptor, read, write


class FreshPackageContract(unittest.TestCase):
    def test_root_rejects_disk_memory_or_io_shortfall(self):
        base={"available_gib":52,"memory_kib":11000000,"io_full_avg60":1}
        for field,value in (("available_gib",49),("memory_kib",10000000),("io_full_avg60",21)):
            with self.subTest(field=field),patch("gbs_package.available",return_value={**base,field:value}):
                with self.assertRaisesRegex(ValueError,"shared resource admission blocked"):
                    checked_resources(Path("."))
        with patch("gbs_package.available",return_value=base):
            self.assertEqual(checked_resources(Path(".")),base)

    def test_cache_escape_and_wrong_sha_reject(self):
        with TemporaryDirectory() as temp:
            folder=Path(temp)
            rpm=folder/"test.rpm"
            rpm.write_bytes(b"known bytes")
            manifest=folder/"SHA256SUMS"
            manifest.write_text("0"*64+"  ../test.rpm\n")
            with self.assertRaisesRegex(ValueError,"invalid cache inventory"):
                seed_cache(folder,folder/"out")
            manifest.write_text("0"*64+"  test.rpm\n")
            with self.assertRaisesRegex(ValueError,"dependency RPM cache changed"):
                seed_cache(folder,folder/"out")
            self.assertFalse((folder/"out").exists())

    def test_gbs_config_rehomes_only_ephemeral_paths(self):
        with TemporaryDirectory() as temp:
            root=Path(temp)
            original=root/"gbs.conf"
            original.write_text("[general]\ntmpdir = /old/tmp\nbuildroot = /old/root\nprofile = profile.approved\n"
                                "[profile.approved]\nrepos = repo.locked\n[repo.locked]\nurl = https://example.org/repo\n")
            lane=root/"lane"
            lane.mkdir()
            actual,profile=prepare_config(original,lane)
            self.assertEqual(profile,"approved")
            self.assertIn(f"tmpdir = {lane/'tmp'}",actual.read_text())
            self.assertIn("url = https://example.org/repo",actual.read_text())
            self.assertIn("/old/tmp",original.read_text())

    def test_same_baseline_tu_binds_to_both_manifest_directories(self):
        path=Path(__file__).resolve().parents[1]/"tools/package-capture/runner.py"
        entry=runpy.run_path(str(path))
        run=entry["generation_inputs"]
        adapter=SimpleNamespace(NAME="original-demo",SONAME="libarbitrary.so.3",PHASE={"kind":"NONE"},
                                INSTALL_PATH="/usr/lib/libarbitrary.so.3",
                                LINK_POLICY="captured-defaults",__file__=__file__)
        with TemporaryDirectory() as temp:
            root=Path(temp)
            inputs=root/"inputs"
            tools=inputs/"bin"
            tools.mkdir(parents=True)
            for name in ("llvm-profdata","ld.lld","readelf","llvm-objdump","qemu-arm-static"):
                (tools/name).touch()
            source=root/"source"
            source.mkdir()
            capture=root/"CAPTURE.json"
            capture.write_text('{"records": []}')
            evidence=descriptor(capture)
            side={"objects":[{"tu":{"cwd":str(source)}}]}
            role={"source":side,"target":evidence,"program":evidence,"expected":evidence,
                  "source_tree":str(source),"guest_source_tree":"/source",
                  "workloads":[],"evidence":[],"runtime":str(root),"tools":{"ld.lld":"test"}}
            training={**role,"capture":evidence}
            for mode in ("entry","temporal"):
                out=root/mode/"inputs"
                out.parent.mkdir()
                run(inputs,adapter,mode,role,training,out)
                doc=read(out/"target.json")
                self.assertEqual((out/doc["release"]["objects"][0]["tu"]["cwd"]).resolve(),source)
                self.assertEqual(role["source"]["objects"][0]["tu"]["cwd"],str(source))
                self.assertEqual(doc["dso_name"],"libarbitrary.so.3")

    def test_owned_worker_is_exact_sealed_lane(self):
        entry=runpy.run_path(str(Path(__file__).resolve().parents[1]/"tools/package-capture/runner.py"))
        with TemporaryDirectory() as temp:
            root=Path(temp)
            lane=root/"runs/lane"
            worker=lane/"GBS-ROOT/local/BUILD-ROOTS/scratch.armv7l.0"
            worker.mkdir(parents=True)
            write(lane/"ROLE.json",{"status":"PASS","owned_worker":str(worker)})
            self.assertEqual(entry["owned_worker"](root,lane,worker),worker)
            other=root/"runs/other/GBS-ROOT/local/BUILD-ROOTS/scratch.armv7l.0"
            other.mkdir(parents=True)
            with self.assertRaisesRegex(ValueError,"unowned"):
                entry["owned_worker"](root,lane,other)
            alias=root/"runs/alias"
            alias.symlink_to(lane)
            with self.assertRaisesRegex(ValueError,"unowned"):
                entry["owned_worker"](root,alias,worker)

    def test_qemu_environment_and_candidate_lookup_order(self):
        with patch.dict(os.environ,{"LD_PRELOAD":"alien","LLVM_PROFILE_FILE":"stale","CAPTURE_TEST":"keep"},clear=True):
            self.assertEqual(environment(),{"CAPTURE_TEST":"keep"})
        self.assertEqual(qemu_args("qemu","sysroot","candidate",("baseline",))[-1],
                         "LD_LIBRARY_PATH=candidate:baseline")


if __name__=="__main__":
    unittest.main()
