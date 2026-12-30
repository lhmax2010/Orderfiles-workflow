"""Real x86-64 host COMDAT inputs exercise ownership logic only."""
from pathlib import Path
import os
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "workflow/generic"))
from comdat import groups
from identity import ELF, owned_functions

NAME = "_Z6choicev"
OBJ = """
.section .text._Z6choicev,"axG",@progbits,_Z6choicev,comdat
.weak _Z6choicev
.type _Z6choicev,@function
_Z6choicev:
mov $${value}, %eax
ret
.size _Z6choicev, .-_Z6choicev
"""


class ComdatTests(unittest.TestCase):
    def setUp(self):
        self.lld = os.environ.get("K1_HOST_LLD") or shutil.which("ld.lld")
        if not self.lld or not shutil.which("cc"):
            self.skipTest("host LLD and compiler required")
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.temp = Path(scratch.name)
        for label, value in (("a", 11), ("b", 22)):
            source = self.temp / (label + ".s")
            source.write_text(OBJ.replace("${value}", str(value)))
            subprocess.run(["cc", "-c", source.name, "-o", label + ".o"], cwd=self.temp, check=True)

    def record(self, order=("a.o", "b.o")):
        subprocess.run([self.lld, "-shared", "--no-demangle", "-Map=x.map", "-o", "x.so", *order],
                       cwd=self.temp, check=True)
        out = self.temp / "x.so"
        elf = ELF(out)
        try:
            regions = {s.name: (s.address, s.size) for s in elf.sections if s.flags & 4 and s.size}
        finally:
            elf.data.close()
        carrier = {"tu": (self.temp, self.temp/"source", ("tu", "digest"))}
        # Add a separate live non-group label only when part of the real link Map.
        return {"elf": out, "map": self.temp / "x.map", "sections": regions,
                "objects": {label: {"path": self.temp / label, **carrier} for label in order
                            if f"{label}:(.text.{NAME})" in (self.temp / "x.map").read_text()}}

    def test_exact_group_signature_and_actual_prevailing_member(self):
        for order in (("a.o", "b.o"), ("b.o", "a.o")):
            record = self.record(order)
            elf = ELF(self.temp / order[1])
            try:
                self.assertEqual([name for name, _ in groups(elf)], [NAME])
            finally:
                elf.data.close()
            final, owned = owned_functions(record, {NAME})
            self.assertEqual(len(final[NAME]), 1)
            self.assertEqual({row[3] for row in owned[NAME]}, {order[0]})

    def test_group_input_extent_without_exact_symbol_does_not_prove_owner(self):
        record = self.record()
        p = record["map"]
        p.write_text("\n".join(line for line in p.read_text().splitlines()
                               if not line.endswith(" " + NAME)) + "\n")
        final, owned = owned_functions(record, {NAME})
        self.assertEqual(len(final[NAME]), 1)
        self.assertFalse(owned[NAME])
