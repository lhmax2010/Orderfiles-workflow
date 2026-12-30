"""Negative reproductions for the independent v1.2 review."""

from copy import deepcopy
from io import BytesIO
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"workflow"/name) for name in ("v12", "v1", "generic")]
from build_id_gate import check_b, check_injection_scope, check_stage_injection, link_inputs, no_build_id_stock
from dso_interface import require_same_interface
from exclusion_policy import apply_policy
from inline_proofs import EXCLUDED
from native_link import build_id_args
from native_map import approved_emulator
from privilege_boot import APPROVED, BOOT_RACE, COMMAND_SHA256, DB_FILES, PrivilegeBootProof, admitted
from device_sdb import DeviceTargetError, PRIVILEGE_CHECKER
from profile import load
from provenance import descriptor, sha, write
from stages import check_generation_modes, policy_modes
from unique_linkage import prove_deviation


class ReviewBlockers(unittest.TestCase):
    def test_b01_injection_without_stock_and_skipped_stage_checks_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "NO-GO.*stock ELF"):
            build_id_args(["-shared", "a.o"])
        with self.assertRaisesRegex(ValueError, "scope differs"):
            check_stage_injection({}, {"links": {"lib.so": {"deviations": ["PRODUCT_BUILD_ID_INJECTED"]}}})
        need_link = {"lib.so": {"argv": ["-shared", "a.o"]}}
        with TemporaryDirectory() as tmp:
            elf = Path(tmp)/"lib.so"
            subprocess.run(["cc", "-shared", "-Wl,--build-id=none", "-x", "c", "-o", elf, "-"],
                           input="int api(void) {return 1;}", text=True, check=True)
            profile = {"targets": [{"soname": "lib.so"}]}
            site = {"product_build_id_stock": {"lib.so": {"packaged": descriptor(elf), "build_id": None}}}
            self.assertEqual(no_build_id_stock(profile, site), {"lib.so": sha(elf)})
            self.assertEqual(check_injection_scope(profile, site, need_link), {"lib.so"})
            with self.assertRaisesRegex(ValueError, "explicit stock ELF"):
                check_injection_scope(profile, {}, need_link)

    def test_b02_standard_defaults_and_explicit_switches_bind_release(self):
        source = ROOT/"examples/v12/dali3.json"
        default = load(source)
        expected = dict.fromkeys(("strict_total_limit", "alias_groups", "comdat_prevailing"), True)
        self.assertEqual(policy_modes(default), expected)
        with TemporaryDirectory() as tmp:
            here = Path(tmp)
            profile = here/"profile.json"
            write(profile, {**default, "policy": {**default["policy"], **expected, "alias_groups": False}})
            configured = load(profile)
            self.assertFalse(policy_modes(configured)["alias_groups"])
            manifest = here/"target.json"
            write(manifest, {"dso_name": "fixture.so", "exclusion_policy": "exclude-and-record-v1", **expected})
            check_generation_modes(default, manifest, {}, None)
            with self.assertRaisesRegex(ValueError, "modes differ"):
                check_generation_modes(configured, manifest, {}, None)

    def test_b02_three_inline_exclusions_out_of_one_hundred_are_rejected(self):
        names = [f"sym{i}" for i in range(100)]
        inline = set(names[:3])
        rows = [(n, n, EXCLUDED if n in inline else "INCLUDED", "") for n in names]
        proofs = {n: {"verdict": EXCLUDED} for n in inline}
        with TemporaryDirectory() as tmp:
            elf = Path(tmp)/"elf"
            elf.write_bytes(b"scope")
            image = {"elf": elf, "map": elf, "objects": {}}
            positions = {n: {(".text", f"{n}.o:(.text)", i*8, 8)} for i,n in enumerate(names)}
            owners = {n: {("cwd", "source", ("source.c", i), "", ".text", i*8, 8, f"{n}.o:(.text)")}
                      for i,n in enumerate(names)}
            definitions = {n: {(n, 0)} if n not in inline else set() for n in names}
            inputs = {n: {(n, 0)} if n not in inline else set() for n in names}
            data = SimpleNamespace(training=image, release=image, closure=None, strict_exclusions=True,
                                   non_inline_limit=2, alias_exclusions=False)
            with patch("release_validator.archive_inputs", return_value=(None,[],{})), \
                 patch("exclusion_policy.indexes", return_value=(definitions, inputs, owners, ())), \
                 patch("exclusion_policy.map_ranks", return_value=positions):
                _, decision = apply_policy(data, rows, proofs, {})
                self.assertEqual(decision["status"], "BLOCKED")
                self.assertEqual(decision["categories"], {"INLINE_ONLY": 3})
                self.assertIn("total exclusions exceed 2%", decision["reason"])

    def test_b03_text_cannot_stand_in_for_selected_native_elf(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            first, second = root/"ordinary", root/"renamed"
            first.write_text("ordinary text")
            second.write_text("renamed text")
            original, renamed = root/"ordinary.o", root/"renamed.o"
            subprocess.run(["cc", "-c", "-ffunction-sections", "-x", "c", "-o", original, "-"],
                           input="static int helper(void) { return 7; } int api(void) { return helper(); }",
                           text=True, check=True)
            subprocess.run(["objcopy", "--redefine-sym", "helper=helper.__uniq.123", original, renamed], check=True)
            libs = {"lib.so": ["object.o"]}
            selected = {"lib.so": first}
            native = {"lib.so": {"elf": descriptor(first), "map": descriptor(first), "closure": descriptor(first)}}
            old = {"object.o": {"argv": ["clang"], "cwd": "/", "compiler": "same",
                                 "instrumented": False, "object": descriptor(original)}}
            new = {"object.o": {**old["object.o"], "argv": ["clang", "-funique-internal-linkage-names"],
                                "object": descriptor(renamed)}}
            with self.assertRaisesRegex(ValueError, "Unsupported ELF header"):
                prove_deviation(root, old, new, libs, libs, ["lib.so"], selected, {"lib.so": second},
                                before_native=native, after_native=native)

    def test_b05_placeholder_wrong_operand_and_extra_unit_fail(self):
        pinned = dict.fromkeys(DB_FILES, "a"*64)
        approved = {"failed_units": [PRIVILEGE_CHECKER], "pinned_sha256": pinned, "observed_sha256": pinned,
                    "checks": {label: {"argv": args, "exit": 0} for label, args in APPROVED.items()},
                    "commands_sha256": COMMAND_SHA256}
        self.assertEqual(admitted(approved), BOOT_RACE)
        for label, replacement in (("policy", ["/bin/true"]),
                                    ("privacy_backup", [APPROVED["privacy_backup"][0], APPROVED["policy_backup"][1]])):
            with self.subTest(label=label):
                commands = {**APPROVED, label: replacement}
                with self.assertRaisesRegex(ValueError, "unapproved checker"):
                    PrivilegeBootProof(commands, pinned, commands_sha256=COMMAND_SHA256)
                bad = deepcopy(approved)
                bad["checks"][label]["argv"] = replacement
                with self.assertRaises(DeviceTargetError):
                    admitted(bad)
        with self.assertRaises(DeviceTargetError):
            admitted({**approved, "failed_units": [PRIVILEGE_CHECKER, "extra.service"]})

    def test_i02_swapped_digest_rejected_and_archive_members_are_tracked(self):
        old = {"a.o": "a"*64, "b.o": "b"*64, "dependency.so": "c"*64}
        args = ["-shared", "a.o", "b.o", "dependency.so"]
        baseline = [*args, "--build-id=sha1"]
        self.assertEqual(check_b(args, baseline, old, old)["status"], "PASS")
        switched = {**old, "a.o": old["b.o"], "b.o": old["a.o"]}
        result = check_b(args, baseline, old, switched)
        self.assertEqual((result["status"], result["changed_inputs"]), ("FAIL", ["a.o", "b.o"]))
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            obj, archive = root/"a.o", root/"lib.a"
            obj.write_bytes(b"archive member")
            subprocess.run(["ar", "rcs", archive, obj], check=True)
            path = root/"closure.tar"
            with tarfile.open(path, "w") as tar:
                for name, data in (("response.txt", b"--chroot . -shared lib.a"), ("lib.a", archive.read_bytes())):
                    member = tarfile.TarInfo("closure/"+name)
                    member.size = len(data)
                    tar.addfile(member, BytesIO(data))
            self.assertEqual(link_inputs(path)["lib.a(a.o)#0"], sha(obj))

    def test_i03_same_symbols_different_runpath_and_flags_are_rejected(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            outputs = [root/f"{label}.so" for label in ("one", "two", "three")]
            flags = [["-Wl,-rpath,/tmp/a"], ["-Wl,-rpath,/tmp/b"], ["-Wl,-rpath,/tmp/a,-z,now"]]
            for output, extra in zip(outputs, flags, strict=True):
                subprocess.run(["cc", "-shared", "-Wl,-soname,libsame.so", *extra, "-x", "c", "-o", output, "-"],
                               text=True, input="int exported(void) {return 1;}", check=True)
            for other in outputs[1:]:
                with self.assertRaisesRegex(ValueError, "RPATH, RUNPATH or dynamic flags"):
                    require_same_interface(outputs[0], other, "libsame.so")

    def test_i07_uses_site_pinned_emulator_at_nondefault_location(self):
        with TemporaryDirectory() as tmp:
            tool = Path(tmp)/"approved"
            tool.write_text("#!/bin/sh\n echo 'qemu-arm version 9.0.0'\n")
            tool.chmod(0o755)
            site = {"tools": {"qemu": {"sha256": sha(tool), "version": "9.0.0"}}}
            with patch.dict(os.environ, {"ORDERFILE_QEMU": str(tool)}):
                self.assertEqual(approved_emulator(site, 40), tool)
                with self.assertRaisesRegex(ValueError, "architecture"):
                    approved_emulator(site, 183)
                tool.write_text(tool.read_text()+"# changed\n")
                with self.assertRaisesRegex(ValueError, "SHA256"):
                    approved_emulator(site, 40)


if __name__ == "__main__":
    unittest.main()
