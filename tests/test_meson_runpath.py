from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "workflow/v1"), str(ROOT / "workflow/generic")]
from elf_inventory import meson_runpath_prover
from provenance import sha, write


class MesonRunpath(unittest.TestCase):
    def test_target_and_directory_binding(self):
        with TemporaryDirectory() as tmp:
            worker = Path(tmp)
            cwd = worker / "fixture-guest/build"
            (cwd / "meson-info").mkdir(parents=True)
            write(cwd / "meson-info/meson-info.json", {"directories": {"build": "/fixture-guest/build"}})
            (cwd / "target").mkdir()
            (cwd / "provider").mkdir()
            output = cwd / "target/plugin.so"
            output.write_bytes(Path(sys.executable).read_bytes())
            expected = "$ORIGIN/../provider"
            argv = ["-o", "target/plugin.so", "-rpath", expected]
            row = {"actual_argv": argv, "output": "build/target/plugin.so", "exit": 0,
                   "cwd": "/fixture-guest/build", "output_sha256": sha(output)}
            prove = meson_runpath_prover(worker, "/fixture-guest", row, output)
            self.assertEqual(prove([expected])[0]["meson_directory"], "provider")
            with self.assertRaisesRegex(ValueError, "argv"):
                prove(["$ORIGIN/../target"])
            for suffix, reason in (("../../..", "escapes"), ("../missing", "missing")):
                argv[-1] = "$ORIGIN/" + suffix
                with self.assertRaisesRegex(ValueError, reason):
                    prove([argv[-1]])
