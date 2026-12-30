"""Verify local duplicate exclusions against real ELF and LLD Map inputs."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "workflow/generic"))
from exclusion_policy import LOCAL_DUPLICATE, RUNTIME_DUPLICATE, apply_policy, coverage_gate, map_ranks
from alias_groups import indexes
from identity import ELF, local_duplicate_sites, project
from provenance import sha, write


class LocalDuplicateExclusions(unittest.TestCase):
    def setUp(self):
        workspace = TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.lld = os.environ.get("K1_HOST_LLD") or shutil.which("ld.lld")
        self.assertIsNotNone(self.lld, "set K1_HOST_LLD to the approved LLD")
        for index, name in enumerate(("a", "b"), 1):
            source = self.root / f"{name}.c"
            source.write_text(
                f"static __attribute__((noinline, aligned(16))) int collision(int x) {{ return x + {index}; }}\n"
                f"__attribute__((aligned(16))) int keep_{name}(int x) {{ return collision(x); }}\n")
            subprocess.run(["cc", "-c", "-fPIC", "-ffunction-sections", f"{name}.c", "-o", f"{name}.o"],
                           cwd=self.root, check=True, capture_output=True)
        self.manifest = self.root / "policy.json"
        write(self.manifest, {"strict_exclusions": True})

    def link(self, name, units, archive=None):
        path, mapping, closure = (self.root / f"{name}.{ext}" for ext in ("so", "map", "tar"))
        args = [self.lld, "-shared", "-Map", mapping, "-o", path, f"--reproduce={closure}"]
        args.extend(f"{unit}.o" for unit in units)
        if archive:
            subprocess.run(["ar", "rcs", archive, "b.o"], cwd=self.root, check=True, capture_output=True)
            args.extend(("--whole-archive", archive, "--no-whole-archive"))
        subprocess.run(args, cwd=self.root, check=True, capture_output=True)
        elf = ELF(path)
        try:
            sections = {sec.name: (sec.address, sec.size) for sec in elf.sections if sec.flags & 4 and sec.size}
        finally:
            elf.data.close()
        objects = {}
        for unit in units:
            obj, source = (self.root / f"{unit}.{ext}" for ext in ("o", "c"))
            objects[obj.name] = {"path": obj, "sha256": sha(obj),
                                 "tu": (self.root, source, (source.name, sha(source)))}
        return {"elf": path, "map": mapping, "sections": sections, "objects": objects}, closure

    def apply(self, release_units, *, missing_tu=False, archive=None, global_b=False):
        if global_b:
            source = self.root / "b.c"
            source.write_text(source.read_text().removeprefix("static "))
            subprocess.run(["cc", "-c", "-fPIC", "-ffunction-sections", "b.c", "-o", "b.o"],
                           cwd=self.root, check=True, capture_output=True)
        training, _ = self.link("training", ("a",) if archive else ("a", "b"), archive)
        release, closure = self.link("release", release_units)
        if missing_tu:
            del release["objects"]["b.o"]
        data = SimpleNamespace(training=training, release=release, closure=closure,
                               manifest=self.manifest, strict_exclusions=True, non_inline_limit=2)
        _, rows, _ = project(["a.c;collision", "a.c;keep_a"], training, release)
        self.assertEqual(rows[0][2], "AMBIGUOUS_EXACT_SYMBOL")
        order, decision = apply_policy(data, rows, {}, {})
        self.assertEqual(order, ["keep_a"])
        exclusion, = decision["excluded"]
        return decision, exclusion

    def test_distinct_local_definitions_are_excluded_and_count_against_limit(self):
        decision, exclusion = self.apply(("a", "b"))
        self.assertEqual(exclusion["classification"], LOCAL_DUPLICATE)
        self.assertEqual({row["logical_tu"] for row in exclusion["local_duplicate_sites"]}, {"a.c", "b.c"})
        self.assertIn("non-inline exclusions exceed 2%", decision["reason"])
        self.assertEqual(coverage_gate([exclusion], 50)["limited_exclusions"], 1)

    def test_one_release_definition_stays_unknown(self):
        decision, exclusion = self.apply(("a",))
        self.assertEqual(exclusion["classification"], "UNKNOWN")
        self.assertIn("not a named compiler-rt profile archive member", exclusion["reason"])
        self.assertEqual(decision["status"], "BLOCKED")

    def test_unbound_tu_stays_unknown(self):
        decision, exclusion = self.apply(("a", "b"), missing_tu=True)
        self.assertEqual(exclusion["classification"], "UNKNOWN")
        self.assertIn("ET_REL/Map/TU ownership", exclusion["reason"])
        self.assertEqual(decision["status"], "BLOCKED")

    def test_global_definition_and_local_copy_are_bound(self):
        _, exclusion = self.apply(("a", "b"), global_b=True)
        self.assertEqual(exclusion["classification"], LOCAL_DUPLICATE)
        self.assertEqual({row["logical_tu"]: row["binding"] for row in exclusion["local_duplicate_sites"]},
                         {"a.c": "LOCAL", "b.c": "GLOBAL"})

    def test_global_definition_without_tu_stays_unknown(self):
        decision, exclusion = self.apply(("a", "b"), missing_tu=True, global_b=True)
        self.assertEqual(exclusion["classification"], "UNKNOWN")
        self.assertIn("ET_REL/Map/TU ownership", exclusion["reason"])
        self.assertEqual(decision["status"], "BLOCKED")

    def test_profile_runtime_duplicate_is_excluded(self):
        decision, exclusion = self.apply(("a",), archive="libclang_rt.profile-test.a")
        self.assertEqual(exclusion["classification"], RUNTIME_DUPLICATE)
        self.assertEqual(exclusion["runtime_duplicate_site"]["member"], "b.o")
        self.assertIn("non-inline exclusions exceed 2%", decision["reason"])

    def test_non_runtime_archive_duplicate_stays_unknown(self):
        decision, exclusion = self.apply(("a",), archive="libapplication.a")
        self.assertEqual(exclusion["classification"], "UNKNOWN")
        self.assertIn("not a named compiler-rt profile archive member", exclusion["reason"])
        self.assertEqual(decision["status"], "BLOCKED")

    def test_demangled_map_can_bind_exact_local_function_sections(self):
        symbol = "_ZL9collisioni"
        for unit in ("a", "b"):
            file = self.root / f"{unit}.c"
            file.write_text(file.read_text().replace(
                "static __attribute__", f'static int collision(int) __asm__("{symbol}");\nstatic __attribute__'))
            subprocess.run(["cc", "-c", "-fPIC", "-ffunction-sections", f"{unit}.c", "-o", f"{unit}.o"],
                           cwd=self.root, check=True, capture_output=True)
        release, _ = self.link("demangled", ("a", "b"))
        _, _, owners, maps = indexes(release, {symbol})
        positions = map_ranks(release, {symbol})[symbol]
        self.assertFalse(positions)
        proof = local_duplicate_sites(release, symbol, owners[symbol], positions, maps)
        self.assertEqual({row["logical_tu"] for row in proof}, {"a.c", "b.c"})
