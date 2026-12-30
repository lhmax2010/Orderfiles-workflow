"""Independent review cases exercised at the v1.2 entry points."""

from copy import deepcopy
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"workflow"/name) for name in ("v12", "v1", "generic")] + [str(ROOT/"tools")]
from admission import tool
from alias_groups import ALIAS, bind_groups, token
from catalog import check_orders, publish_orders
from core import Inputs, SCHEMA
from device_sdb import DeviceRebootError, SdbMutationError
from identity import ELF, project
from metrics import mann_whitney
from naming_binding import verify_binding
from physical import run_abba
from provenance import artifact, descriptor, read, relocated_artifacts, sha, write
from recovery import recover, run_guarded
from release_v12 import scan
from replay import cross_closure_definitions, unpack
from test_device_v12 import locks_for, mock_measurement
from unique_linkage import compare, distinct_suffixes, unchanged_libraries


class Fx2Review(unittest.TestCase):
    def test_i01_loader_exit_names_both_program_and_library(self):
        with TemporaryDirectory() as tmp:
            profdata = Path(tmp)/"llvm-profdata"
            profdata.write_text("#!/bin/sh\nprintf '%s\\n' 'error while loading shared libraries: libLLVM-test.so: missing' >&2\nexit 127\n")
            profdata.chmod(0o755)
            site = {"tools": {"llvm_profdata": {"sha256": sha(profdata), "version": "22.1.8"}}}
            with patch.dict(os.environ, {"ORDERFILE_PROFDATA": str(profdata)}):
                with self.assertRaisesRegex(ValueError, "llvm-profdata.*127.*missing runtime library libLLVM-test.so"):
                    tool(site, "llvm_profdata")

    def test_i04_alias_same_physical_match_with_only_tu_or_source_changed_is_unranked(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root/"alias.c"
            source.write_text('int alpha(void) { return 7; }\nextern __typeof(alpha) beta __attribute__((alias("alpha")));\n')
            subprocess.run(["cc", "-ffunction-sections", "-c", source.name, "-o", "alias.o"], cwd=root, check=True)
            subprocess.run([os.environ["K1_HOST_LLD"], "-shared", "--no-demangle", "-Map=alias.map", "-o", "alias.so",
                            "alias.o"], cwd=root, check=True)
            out, obj = root/"alias.so", root/"alias.o"
            elf = ELF(out)
            try:
                sections = {s.name:(s.address,s.size) for s in elf.sections if s.flags & 4 and s.size}
            finally:
                elf.data.close()
            rec = {"elf":out, "map":root/"alias.map", "sections":sections, "build_id":"fixture",
                   "objects":{"alias.o":{"path":obj, "sha256":sha(obj), "tu":(root,source,("alias.c",sha(source)))}}}
            key = token(("alpha", "beta"))
            aliases = {key:("alpha", "beta")}
            self.assertEqual(bind_groups(rec, rec, aliases)[key]["verdict"], ALIAS)
            for identity in (("different.c", sha(source)), ("alias.c", "f"*64)):
                with self.subTest(identity=identity):
                    changed = deepcopy(rec)
                    changed["objects"]["alias.o"]["tu"] = (root, source, identity)
                    proofs = bind_groups(rec, changed, aliases)
                    order, rows, _ = project([key], rec, changed, alias_groups=proofs)
                    self.assertEqual((order, rows[0][2]), ([], "UNPROVEN_ALIAS_GROUP"))

    def test_i04_missing_captured_comdat_closure_is_rejected(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)/"target.json"
            write(path, {"schema":SCHEMA,"dso_name":"libtest.so","strategy":"google",
                         "profile":{"format":"entry-v1"},"exclusion_policy":"exclude-and-record-v1",
                         "strict_total_limit":True,"tools":{"lld":descriptor(Path(os.environ["K1_HOST_LLD"]))},
                         "training":{},"release":{}})
            with self.assertRaisesRegex(ValueError, "both captured linker closures"):
                Inputs(path)

    def test_i04_both_real_archive_closures_include_nonlive_duplicates(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            roots = []
            for lane in ("training","release"):
                here = root/lane
                here.mkdir()
                source = (f'.section .text.duplicate,"axG",@progbits,duplicate,comdat\n'
                          '.globl duplicate\n.type duplicate,@function\nduplicate:\nret\n.size duplicate, .-duplicate\n')
                (here/"member.s").write_text(source)
                subprocess.run(["cc","-c","member.s","-o","member.o"],cwd=here,check=True)
                subprocess.run(["ar","rcs",lane+".a","member.o"],cwd=here,check=True)
                subprocess.run([os.environ["K1_HOST_LLD"],"-shared","--reproduce=closure.tar","-Map=native.map",
                                "-o","native.so",lane+".a"],cwd=here,check=True)
                self.assertNotIn("duplicate", (here/"native.map").read_text())
                record = {"objects":{},"map":here/"native.map"}
                extracted,_ = unpack(here/"closure.tar",here/"unpacked",record)
                roots.extend((extracted,record))
            hidden = cross_closure_definitions(*roots, {"duplicate"}, root/"part.o")
            self.assertEqual(set(hidden), {"duplicate"})
            self.assertEqual([Path(label).name for label in hidden["duplicate"]],
                             ["release.a(member.o)","training.a(member.o)"])

    def test_i04_renaming_rejects_omissions_collisions_external_targets_and_changed_sibling(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            def compile_unit(name, text):
                output = root/(name+".o")
                subprocess.run(["cc","-g","-ffunction-sections","-c","-x","c","-o",output,"-"],
                               input=text,text=True,check=True)
                return output

            source = "extern int other(void); static int helper(void) {return other();} int api(void) {return helper();}"
            base = compile_unit("base",source)
            renamed_decl = 'static int helper(void) __asm__("helper.__uniq.555"); '
            renamed = compile_unit("renamed",renamed_decl+source)
            witness = compare(base,renamed)
            with self.assertRaisesRegex(ValueError,"repeats across"):
                distinct_suffixes([{"tu":"one.c",**witness},{"tu":"two.c",**witness}])
            with self.assertRaisesRegex(ValueError,"missing the unique suffix"):
                compare(base,base)
            with self.assertRaisesRegex(ValueError,"relocation .*targets changed"):
                compare(base,compile_unit("external",renamed_decl+source.replace("other","wrong")))
            with self.assertRaisesRegex(ValueError,"other Release ELF changed"):
                unchanged_libraries({"keep.so":base,"selected.so":base},{"keep.so":renamed,"selected.so":renamed},
                                    ["selected.so"])
            proof=root/"proof.json"
            write(proof,{"status":"PASS","deviation":"UNIQUE_INTERNAL_LINKAGE_NAMES","targets":["selected.so"],
                         "native":{"selected.so":{"after":{"elf":descriptor(base)}}}})
            with self.assertRaisesRegex(ValueError,"actual target elf"):
                verify_binding(root,descriptor(proof),"selected.so",{"elf":descriptor(renamed),"map":descriptor(base)})

    def test_i06_mutation_and_reboot_timeout_require_recovery_before_next_run(self):
        for error in (SdbMutationError("partially installed"), DeviceRebootError("timed out")):
            with self.subTest(error=type(error).__name__), TemporaryDirectory() as tmp:
                root=Path(tmp)
                adapter=mock_measurement(root)
                if isinstance(error,SdbMutationError):
                    adapter.install.side_effect=error
                else:
                    adapter.boot.side_effect=error
                state,run=root/"device-state.json",root/"run"
                locks=locks_for(root)
                with self.assertRaises(type(error)):
                    run_guarded(state,locks,"fixture-board","abba",run,None,
                                lambda bind:run_abba(adapter,run,(),settle=0,bind_recovery=bind))
                self.assertEqual(read(state)["status"],"HELD")
                adapter.restore.assert_not_called()
                self.assertTrue((run/"recovery-held.json").is_file())
                next_run=Mock()
                with self.assertRaisesRegex(ValueError,"unresolved recovery-held"):
                    run_guarded(state,locks,"fixture-board","abba",root/"blocked",None,next_run)
                next_run.assert_not_called()
                initial={"serial":"fixture-board","image":"fixture-image","boot_id":"damaged"}
                boot={**initial,"boot_id":"diagnostic"}
                adapter.recovery_identity.return_value=initial
                adapter.recovery_reboot.return_value=boot
                adapter.recovery_inventory.return_value={"boot_id":"diagnostic","packages":{"fixture":"fixture-1.armv7l"}}
                adapter.recovery_restore.side_effect=lambda plan, backup, old, before, boot, output:adapter.restore(output)
                result=recover(lambda:adapter,state,locks,"fixture-board",root/"recovery")
                self.assertEqual(read(result)["status"],"PASS")
                self.assertEqual(read(state)["status"],"STOCK")
                retry=root/"retry"
                def finish(bind):
                    raise ValueError("next run entered after verified STOCK")
                with self.assertRaisesRegex(ValueError, "next run entered"):
                    run_guarded(state,locks,"fixture-board","abba",retry,None,finish)

    def test_i08_three_review_samples_link_local_binary_and_archive_headers(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            p=root/"review"
            samples=["fd23"+":4567::a","/work"+"space/customer/build.o","creden"+"tial="+"invented9281"]
            p.write_text("\n".join(samples))
            findings=scan({p.name:p},set())
            self.assertEqual({r["rule"] for r in findings},{"local_ipv6","build_root","credential_assignment"})
            raw=root/"binary"
            raw.write_bytes(b"\xff\x00"+("fe80"+":abcd::1%eth0").encode()+b"\xff")
            zipped=root/"metadata.zip"
            with zipfile.ZipFile(zipped,"w") as archive:
                archive.writestr("nested/payload","synthetic")
                archive.comment=samples[2].encode()
            packed=root/"metadata.tar.gz"
            with tarfile.open(packed,"w:gz") as archive:
                info=tarfile.TarInfo(samples[1].lstrip("/"))
                info.pax_headers={"replay.source":samples[1]}
                archive.addfile(info,io.BytesIO(b""))
            manual={}
            results=scan({path.name:path for path in (raw,zipped,packed)},set(),manual)
            self.assertIn("binary",manual["non_text_payload_semantics"])
            self.assertIn("metadata.zip",manual["archive_member_payload_and_provenance"])
            self.assertIn(("metadata.zip","archive_header","credential_assignment"),
                          {(r["file"],r["scope"],r["rule"]) for r in results})
            self.assertIn(("metadata.tar.gz","archive_header","build_root"),
                          {(r["file"],r["scope"],r["rule"]) for r in results})

    def test_i09_synthetic_pcm_is_byte_identical(self):
        with TemporaryDirectory() as tmp:
            output=Path(tmp)/"held-out.s16le"
            fixtures=ROOT/"workflow/v1/workloads/gstreamer"
            subprocess.run([sys.executable,"-B",fixtures/"generate-held-out.py",output],check=True,capture_output=True)
            self.assertEqual(output.read_bytes(),(fixtures/output.name).read_bytes())

    def test_s01_relocation_requires_mirrored_bytes_without_falling_back(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            original=root/"original"
            original.write_text("original bytes")
            ref=descriptor(original)
            mirror=root/"mirror"
            relocated=mirror/original.relative_to("/")
            relocated.parent.mkdir(parents=True)
            with relocated_artifacts(mirror,root/"out"):
                with self.assertRaisesRegex(ValueError,"SHA256 mismatch"):
                    artifact(root,ref)
                relocated.symlink_to(original)
                with self.assertRaisesRegex(ValueError,"escapes"):
                    artifact(root,ref)
                relocated.unlink()
                relocated.write_bytes(original.read_bytes())
                original.unlink()
                self.assertEqual(artifact(root,ref),relocated)
                relocated.write_text("altered")
                with self.assertRaisesRegex(ValueError,"SHA256 mismatch"):
                    artifact(root,ref)

    def test_s02_published_two_sided_tail_values(self):
        self.assertAlmostEqual(mann_whitney([1],[2,2])[1],1/3)
        for family, pairs in read(ROOT/"tests/data/published-p-values.json").items():
            for metric, row in pairs.items():
                with self.subTest(family=family,metric=metric):
                    self.assertAlmostEqual(mann_whitney(row["left"],row["right"])[1],row["p"],places=9)

    def test_s03_fault_after_staged_group_move_keeps_complete_old_catalogue(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"orders"
            root.mkdir()
            old=root/"old.order"
            old.write_text("old\n")
            (root/"SHA256SUMS").write_text(f"{sha(old)}  old.order\n")
            (root/"SOURCES.tsv").write_text(f"copy\toriginal\nold.order\t{old}\n")
            original={"old.order":sha(old)}
            candidate=root.parent/"candidate.order"
            candidate.write_text("new\n")
            initial={item.name:item.read_bytes() for item in root.iterdir()}
            def fail(staged,destination,marker):
                self.assertTrue((staged/"Example/G/lib.so.order").is_file())
                raise OSError("injected first replacement failure")
            with patch("catalog.publish",side_effect=fail), self.assertRaisesRegex(OSError,"first replacement"):
                publish_orders(root,original,{"lib.so":candidate},"Example/G")
            self.assertEqual({item.name:item.read_bytes() for item in root.iterdir()},initial)
            self.assertEqual(check_orders(root,original)[1],original)
            self.assertEqual(publish_orders(root,original,{"lib.so":candidate},"Example/G"),2)
            self.assertEqual(check_orders(root,original)[1]["Example/G/lib.so.order"],sha(candidate))
