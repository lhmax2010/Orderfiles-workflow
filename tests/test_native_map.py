"""Check the spelling-only projection against changed compiler and linker evidence."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

WORKFLOW = Path(__file__).resolve().parents[1] / "workflow"
sys.path[:0] = [str(WORKFLOW / name) for name in ("v1", "generic")]

from native_map import verify_projection

HEADER = "     VMA      LMA     Size Align Out     In      Symbol\n"
SECTIONS = (
    "    1000     1000       10     4 .text\n"
    "    1000     1000       10     4         a.o:(.text._ZN1AC2Ev)\n"
)
DEMANGLED = HEADER + SECTIONS + "    1001     1001       10     1                 A:" ":A()\n"
MANGLED = HEADER + SECTIONS + "    1001     1001       10     1                 _ZN1AC2Ev\n"


class MapProjectionTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.original_map, self.captured_elf, self.replay_map, self.replay_elf, self.raw_map, self.raw_elf = (
            root / name for name in ("original.map", "captured.so", "replay.map", "replay.so", "raw.map", "raw.so"))
        self.original_map.write_text(DEMANGLED)
        self.replay_map.write_text(DEMANGLED)
        self.raw_map.write_text(MANGLED)
        for path in (self.captured_elf, self.replay_elf, self.raw_elf):
            path.write_bytes(b"exact ELF")

    def verify(self):
        verify_projection(self.original_map, self.captured_elf, self.replay_map, self.replay_elf,
                          self.raw_map, self.raw_elf)

    def test_accept_spelling_only(self):
        self.verify()

    def test_reject_different_elf(self):
        self.raw_elf.write_bytes(b"changed ELF")
        with self.assertRaisesRegex(ValueError, "replayed ELF differs"):
            self.verify()

    def test_reject_wrong_captured_map(self):
        self.replay_map.write_text(DEMANGLED.replace("A:" ":A()", "B:" ":B()"))
        with self.assertRaisesRegex(ValueError, "replayed default Map differs"):
            self.verify()

    def test_reject_changed_symbol_coordinate(self):
        self.raw_map.write_text(MANGLED.replace("1001", "1003"))
        with self.assertRaisesRegex(ValueError, "mangled Map changes recorded positions"):
            self.verify()

    def test_reject_competing_input(self):
        self.raw_map.write_text(MANGLED.replace("a.o", "b.o"))
        with self.assertRaisesRegex(ValueError, "mangled Map changes recorded positions"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
