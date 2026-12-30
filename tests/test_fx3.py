"""Same-package Build ID exception and explicit ARM compiler execution."""

import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"workflow"/name) for name in ("v12", "v1", "generic")]
from build_id_gate import (INJECTED, OPTION, InjectionCycle, check_b, check_c, elf_shape,
                           prove_byte_relink, prove_injection_graph, sibling_input)
from guest_tool import run_guest_tool
from provenance import descriptor, read, sha, write
from workload import compile_workload, compiler_command

CMD = ["-shared", "main.o"]
MEMBER = "tree/libsibling.so.1"


class BuildIdSiblingTests(unittest.TestCase):
    def fixture(self, folder, *, runpath_changed=False, relocatable=False, code_changed=False):
        paths = (folder/"ordinary", folder/"baseline")
        archive = folder/"a-link.tar"
        linker = os.environ["K1_HOST_LLD"]
        for index, file in enumerate(paths):
            obj = file if relocatable else folder/f"main-{index}.o"
            subprocess.run(["cc", "-c", "-fPIC", "-x", "c", "-o", obj, "-"],
                           input=f"int api(void) {{return {7+int((relocatable or code_changed) and index)};}}",
                           text=True, check=True)
            if not relocatable:
                rpath = "/other" if index and runpath_changed else "/lib"
                flags = [OPTION, "--reproduce=" + str(archive)] if index else []
                subprocess.run([linker, "-shared", "-soname", "libsibling.so.1", "-rpath", rpath,
                                *flags, "-o", file, obj], check=True)
        old, new = paths
        a = {"status": "PASS", "ordinary_pre_strip_sha256": sha(old)}
        result = {"deviation": INJECTED, "soname": "libsibling.so.1", "output_in_closure": MEMBER,
                  "a": a, "b": {"status": "PASS"}, "c": check_c(elf_shape(old), elf_shape(new)),
                  "d": {"status": "PASS"}, "ordinary": descriptor(old), "baseline": descriptor(new)}
        if not relocatable and not runpath_changed:
            def execute(closure, argv, path):
                subprocess.run([linker, *argv, "-o", path], cwd=closure, check=True)
                return {"linker": sha(Path(linker))}
            result["byte_relink"] = prove_byte_relink(old, new, archive, folder/"proof-work", execute,
                                                     native_argv=["-rpath", "/lib"])
        proof = folder/"proof.json"
        write(proof, result)
        return old, new, proof

    def decide(self, old, new, proof, **changes):
        before = {MEMBER: sha(old), "main.o": "a"*64, "lib.a(one.o)#0": "b"*64}
        after = {**before, MEMBER: sha(new), **changes}
        def check(path, left, right):
            if path != MEMBER:
                raise ValueError("outside selected same-package outputs")
            return sibling_input(proof, path, left, right)
        return check_b(CMD, [*CMD, OPTION], before, after, prove_sibling=check)

    def test_real_injected_dso_is_accepted_with_proof_ref(self):
        with TemporaryDirectory() as tmp:
            old, new, proof = self.fixture(Path(tmp))
            result = self.decide(old, new, proof)
            self.assertEqual(result["status"], "PASS")
            self.assertFalse(result["inputs_exact"])
            self.assertEqual(result["sibling_exceptions"], [{
                "path": MEMBER, "ordinary_sha256": sha(old), "baseline_sha256": sha(new),
                "soname": "libsibling.so.1", "proof": descriptor(proof)}])

    def test_shapes_and_interfaces_can_match_with_distinct_code_bytes(self):
        with TemporaryDirectory() as tmp:
            old, new, proof = self.fixture(Path(tmp), code_changed=True)
            evidence = read(proof)
            self.assertEqual(evidence["c"]["status"], "PASS")
            self.assertEqual(evidence["byte_relink"]["status"], "FAIL")
            result = self.decide(old, new, proof)
            self.assertEqual(result["status"], "FAIL")
            self.assertIn("byte-identical", result["rejected_inputs"][MEMBER])

    def test_matching_shape_and_interface_do_not_bind_a_changed_a_side(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            old, new, proof = self.fixture(root)
            linker = os.environ["K1_HOST_LLD"]
            forged = root/"forged"
            subprocess.run(["cc", "-c", "-fPIC", "-x", "c", "-o", root/"changed.o", "-"],
                           input="int api(void) {return 13;}", text=True, check=True)
            subprocess.run([linker, "-shared", "-soname", "libsibling.so.1", "-rpath", "/lib",
                            OPTION, "-o", forged, root/"changed.o"], check=True)
            def execute(closure, argv, path):
                subprocess.run([linker, *argv, "-o", path], cwd=closure, check=True)
                return {}
            relink = prove_byte_relink(old, forged, root/"a-link.tar", root/"forged-proof", execute,
                                       native_argv=["-rpath", "/lib"])
            self.assertEqual(check_c(elf_shape(old), elf_shape(forged))["status"], "PASS")
            self.assertNotEqual(sha(new), sha(forged))
            self.assertEqual(relink["without_build_id"]["status"], "PASS")
            self.assertEqual(relink["with_build_id"]["status"], "FAIL")
            write(proof, {**read(proof), "baseline": descriptor(forged), "byte_relink": relink})
            self.assertEqual(self.decide(old, forged, proof)["status"], "FAIL")

    def test_nondeterministic_build_id_stops_relink(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            old, new, _ = self.fixture(root)
            linker = os.environ["K1_HOST_LLD"]
            runs = iter(("0x" + "1"*40, "0x" + "2"*40))
            def execute(closure, argv, path):
                changed = ["--build-id=" + next(runs) if arg == OPTION else arg for arg in argv]
                subprocess.run([linker, *changed, "-o", path], cwd=closure, check=True)
                return {}
            with self.assertRaisesRegex(ValueError, "nondeterministic"):
                prove_byte_relink(old, new, root/"a-link.tar", root/"nondeterministic", execute,
                                  native_argv=["-rpath", "/lib"])

    def test_noninjected_failed_c_and_mismatched_outputs_are_rejected(self):
        with TemporaryDirectory() as tmp:
            old, new, proof = self.fixture(Path(tmp))
            document = read(proof)
            for fields, reason in (({"deviation": None}, "proofs a–d"),
                                   ({"c": {"status": "FAIL"}}, "proofs a–d"),
                                   ({"d": {"status": "FAIL"}}, "proofs a–d"),
                                   ({}, "digests do not match")):
                with self.subTest(fields=fields):
                    write(proof, {**document, **fields})
                    decision = self.decide(old, new, proof, **({MEMBER: "e"*64} if not fields else {}))
                    self.assertEqual(decision["status"], "FAIL")
                    self.assertIn(reason, decision["rejected_inputs"][MEMBER])

    def test_runpath_and_et_rel_cannot_serve_as_an_exception(self):
        for options, diagnostic in (({"runpath_changed": True}, "RUNPATH"), ({"relocatable": True}, "ET_DYN")):
            with self.subTest(options=options), TemporaryDirectory() as tmp:
                old, new, proof = self.fixture(Path(tmp), **options)
                # Challenge the actual binary interface even if the other claims are already PASS.
                value = read(proof)
                write(proof, {**value, "c": {"status": "PASS"}})
                verdict = self.decide(old, new, proof)
                self.assertEqual(verdict["status"], "FAIL")
                self.assertIn(diagnostic, verdict["rejected_inputs"][MEMBER])

    def test_et_rel_archive_member_and_swapped_input_digests_still_fail(self):
        with TemporaryDirectory() as tmp:
            old, new, proof = self.fixture(Path(tmp))
            for changes in ({"main.o": "c"*64}, {"lib.a(one.o)#0": "c"*64},
                            {"main.o": "b"*64, "lib.a(one.o)#0": "a"*64}):
                with self.subTest(changes=changes):
                    result = self.decide(old, new, proof, **changes)
                    self.assertEqual(result["status"], "FAIL")
                    self.assertEqual(set(result["rejected_inputs"]), changes.keys())

    def test_dependency_order_and_cycle(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            old, new, proof = self.fixture(root)
            sibling = read(proof)
            dependent = {**sibling, "output_in_closure": "tree/dependent.so"}
            rows = {"dependent.so": dependent, "libsibling.so.1": sibling}
            call_order = []
            def compare(name, prove):
                call_order.append(name)
                if name == "dependent.so":
                    answer = check_b(CMD, [*CMD, OPTION], {MEMBER: sha(old)}, {MEMBER: sha(new)}, prove_sibling=prove)
                    self.assertTrue((root/"by-order/libsibling.so.1/build-id-proof.json").exists())
                    return answer
                return check_b(CMD, [*CMD, OPTION], {"main.o": "a"*64}, {"main.o": "a"*64})
            self.assertEqual(prove_injection_graph(rows, compare, root/"by-order")["dependent.so"]["b"]["status"], "PASS")
            self.assertEqual(call_order, list(rows))
            order = read(root/"by-order/dependency-order.json")
            self.assertEqual([row["target"] for row in order["decision_order"]], list(reversed(rows)))
            self.assertEqual([(row["producer"], row["consumer"]) for row in order["sibling_dependencies"]],
                             [("libsibling.so.1", "dependent.so")])
            def cycle(name, prove):
                path = MEMBER if name == "dependent.so" else "tree/dependent.so"
                return check_b(CMD, [*CMD, OPTION], {path: sha(old)}, {path: sha(new)}, prove_sibling=prove)
            with self.assertRaisesRegex(InjectionCycle, "cyclic Build ID"):
                prove_injection_graph(rows, cycle, root/"cycle")


class ExplicitGuestTests(unittest.TestCase):
    def test_arm_compiler_probe_never_executes_guest_directly(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            compiler = root/"usr/bin/clang"
            compiler.parent.mkdir(parents=True)
            header = b"\x7fELF\x01\x01\x01" + b"\0"*9
            compiler.write_bytes(header + struct.pack("<HHIIIIIHHHHHH", 2, 40, 1, 0, 0, 0,
                                                      0x05000000, 52, 0, 0, 0, 0, 0))
            qemu = root/"approved-emulator"
            qemu.write_bytes(b"approved emulator")
            site = {"tools":{"qemu":{"version":"fixture","sha256":sha(qemu)}}}
            with (patch("guest_tool.approved_emulator", return_value=qemu) as approve,
                  patch("guest_tool.subprocess.run", return_value=SimpleNamespace(stdout="clang version 22.1.1")) as run):
                output, evidence = run_guest_tool(root, site, ["/usr/bin/clang", "-###"],
                                                  cwd="/usr/bin", checksum=sha(compiler))
                argv = run.call_args.args[0]
                self.assertEqual(argv[-3:], ["/tmp/orderfile-guest-qemu", "/usr/bin/clang", "-###"])
                index = argv.index(str(qemu))
                self.assertEqual(argv[index-1:index+2], ["--ro-bind", str(qemu), "/tmp/orderfile-guest-qemu"])
                self.assertEqual(approve.call_args.args, (site, 40))
                self.assertEqual(evidence["qemu"], descriptor(qemu))
                self.assertIn("clang version", output)
                with self.assertRaisesRegex(ValueError, "SHA256 differs"):
                    run_guest_tool(root, site, ["/usr/bin/clang", "-###"], checksum="f"*64)
                self.assertEqual(run.call_count, 1)

    def test_workload_runs_the_planned_frontend_and_linker_under_qemu(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            tool = root/"usr/bin/cc"
            linker = tool.with_name("ld.lld")
            tool.parent.mkdir(parents=True)
            tool.write_bytes(b"pinned compiler")
            linker.write_bytes(b"pinned linker")
            approved = {"cc": sha(tool)}
            site = {"guest_compilers": {"cc": {"sha256": sha(tool)}}, "guest_lld": {"sha256": sha(linker)}}
            recipe = compiler_command(approved, ["/bin/sh", "-ec", "cc sample.c $(pkg-config --libs demo)"])
            output = ' "/usr/bin/cc" "-cc1" "sample.c"\n "/usr/bin/ld.lld" "sample.o" "-ldemo"\n'
            calls = [("-ldemo", {}), (output, {"qemu": "driver"}), ("", {"qemu": "frontend"}),
                     ("", {"qemu": "linker"})]
            with patch("workload.run_guest_tool", side_effect=calls) as run:
                proof = compile_workload(root, site, ["--proc", "/proc"], recipe, approved)
                self.assertEqual([call.args[2][0] for call in run.call_args_list],
                                 ["/usr/bin/pkg-config", "/usr/bin/cc", "/usr/bin/cc", "/usr/bin/ld.lld"])
                self.assertTrue(all(call.kwargs["sandbox_args"] == ["--proc", "/proc"]
                                    for call in run.call_args_list))
                self.assertEqual(proof["commands"], [{"qemu": "frontend"}, {"qemu": "linker"}])
            with self.assertRaisesRegex(ValueError, "outside the approved"):
                compiler_command(approved, ["gcc", "sample.c"])
