"""Proofs for scoped local names are fail-closed on compile and ELF changes."""

from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"workflow"/name) for name in ("v12", "generic", "v1")]
from commands import main
from provenance import read, write
from unique_linkage import FLAG, compare, scoped_objects, verify_compile_scope


class NamingProof(unittest.TestCase):
    def test_naming_plan_emits_only_the_selected_library_flags(self):
        with TemporaryDirectory() as tmp:
            source, output = (Path(tmp)/f"{name}.json" for name in ("plan", "flags"))
            write(source, {"targets": ["liba.so"], "before_links": {"liba.so": ["a.o"], "libb.so": ["b.o"]}})
            self.assertEqual(main(["naming-plan", "--plan", str(source), "--output", str(output)]), 0)
            self.assertEqual(read(output)["flags_by_target"], {"liba.so": [FLAG]})

    def test_flags_are_limited_to_nonshared_selected_library_inputs(self):
        links = {"liba.so": ["a.o"], "libb.so": ["b.o"]}
        self.assertEqual(scoped_objects(links, ["liba.so"]), {"a.o"})
        with self.assertRaisesRegex(ValueError, "also linked"):
            scoped_objects({**links, "libb.so": ["a.o", "b.o"]}, ["liba.so"])
        base = {key: {"argv": ["clang", "-c", key], "object": {"sha256": key},
                      "cwd": "/tmp/worker", "compiler": "pinned", "instrumented": False}
                for key in ("a.o", "b.o")}
        after = {**base, "a.o": {**base["a.o"], "argv": [*base["a.o"]["argv"], FLAG],
                                 "object": {"sha256": "changed-a"}}}
        self.assertEqual(verify_compile_scope(base, after, links, links, ["liba.so"]), {"a.o"})
        with self.assertRaisesRegex(ValueError, "another compiler invocation"):
            verify_compile_scope(base, {**after, "b.o": {**after["a.o"]}}, links, links, ["liba.so"])

    def test_real_et_rel_code_and_relocations_are_preserved(self):
        compiler = shutil.which("cc")
        self.assertTrue(compiler, "a host C compiler is required for the naming fixture")
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root/"fixture.c"
            source.write_text("static int internal(int x) { return x+42; } int api(int n) { return internal(n); }")
            common = [compiler, "-g", "-ffunction-sections", "-c", source, "-o"]
            before, after, changed = [root/f"{name}.o" for name in ("old", "new", "changed")]
            subprocess.run([*common, before], check=True)
            declaration = 'static int internal(int) __asm__("internal.__uniq.123");\n'
            source.write_text(declaration + source.read_text())
            subprocess.run([*common, after], check=True)
            self.assertIn("internal", compare(before, after)["renamed"])
            source.write_text(source.read_text().replace("42", "43"))
            subprocess.run([*common, changed], check=True)
            with self.assertRaisesRegex(ValueError, "allocated code/data bytes"):
                compare(before, changed)


if __name__ == "__main__":
    unittest.main()
