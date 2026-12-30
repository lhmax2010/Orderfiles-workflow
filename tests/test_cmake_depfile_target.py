"""Only a recorded CMake -MT base may override the compiler cwd."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

WORKFLOW = Path(__file__).resolve().parents[1] / "workflow"
sys.path[:0] = [str(WORKFLOW / name) for name in ("v1", "generic")]

from identity import cmake_depfile_target
from provenance import descriptor, write


class CMakeDepfileTargetTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.guest = Path("/fixture-guest/package/generated/lib")
        self.base = self.guest.parent
        self.tree = self.base.parent
        self.cwd = self.root / "generated/lib"
        self.cwd.mkdir(parents=True)
        self.cache = self.cwd.parent / "CMakeCache.txt"
        self.cache.write_text(f"CMAKE_CACHEFILE_DIR:INTERNAL={self.base}\n")
        self.target = "lib/CMakeFiles/library.dir/source.cpp.o"
        self.obj = self.cwd / "CMakeFiles/library.dir/source.cpp.o"
        self.obj.parent.mkdir(parents=True)
        self.obj.write_bytes(b"object")
        self.dep = self.root / "compile.d"
        self.dep.write_text(f"{self.target}: source.cpp\n")
        self.record_path = self.root / "record.json"
        self.record = {"cwd": str(self.guest), "argv": ["clang++", "-o", "CMakeFiles/library.dir/source.cpp.o",
                                                         "-MT", self.target, "-c", "source.cpp"],
                       "object": {"path": str(self.base / self.target), "sha256": descriptor(self.obj)["sha256"]},
                       "depfile": {"path": "/evidence/compile.d", "sha256": descriptor(self.dep)["sha256"]}}
        self.refresh()

    def refresh(self):
        write(self.record_path, self.record)
        self.tu = {"original_depfile": descriptor(self.dep),
                   "cmake_depfile_target": {"base": str(self.base), "cache": descriptor(self.cache),
                                            "compile_record": descriptor(self.record_path)}}

    def verify(self):
        return cmake_depfile_target(self.root, self.tu, self.obj, descriptor(self.obj)["sha256"],
                                    self.target, self.cwd, self.guest, self.tree)

    def test_subdirectory_target(self):
        self.assertEqual(self.verify(), (self.cache, self.record_path))

    def test_wrong_cache_contents(self):
        self.cache.write_text("CMAKE_CACHEFILE_DIR:INTERNAL=/unrelated\n")
        self.refresh()
        with self.assertRaisesRegex(ValueError, "target evidence differs"):
            self.verify()

    def test_compiler_target_disagrees(self):
        self.record["argv"][4] = "some-other-target.o"
        self.refresh()
        with self.assertRaisesRegex(ValueError, "compiler output bindings differ"):
            self.verify()

    def test_compiler_object_digest_disagrees(self):
        self.record["object"]["sha256"] = "0" * 64
        self.refresh()
        with self.assertRaisesRegex(ValueError, "compiler output bindings differ"):
            self.verify()

    def test_outside_source_tree(self):
        self.tu["cmake_depfile_target"]["base"] = "/build"
        with self.assertRaisesRegex(ValueError, "invalid CMake depfile target base"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
