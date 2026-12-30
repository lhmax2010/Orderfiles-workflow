import hashlib
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "workflow/generic"))

import core
from capture import ProfileInputs
from collected_profile import CollectedProfile, before_marker, bind_provider
from entry_profile import entry_identity, parse_entry
from identity import project, project_build_path, source_prefix_matches
from package_inputs import package_inputs, phase_policy, run_oracle
from provenance import descriptor, write
from replay import unpack


class CommonContracts(unittest.TestCase):
    def test_captured_map_uses_locked_basename(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            response = root / "response.txt"
            for index, name in enumerate(("eina.map", "../eina.map", "other.map", "/tmp/eina.map")):
                response.write_text(f"--chroot . -shared -Map {name}")
                archive = root / f"closure-{index}.tar"
                with tarfile.open(archive, "w") as stream:
                    stream.add(response, arcname="frozen/response.txt")
                args = archive, root/f"unpack-{index}", {"map": root/"eina.map", "objects": {}}
                if index == 0:
                    unpack(*args)
                else:
                    with self.assertRaisesRegex(ValueError, "unapproved captured map output"):
                        unpack(*args)

    def test_out_of_tree_meson_tu(self):
        tree = Path("/fixture-guest/package")
        guest = tree / "builddir"
        with tempfile.TemporaryDirectory() as temporary:
            local = Path(temporary).resolve()
            cwd = local / "builddir"
            self.assertEqual(project_build_path(cwd, guest, tree, "../src/sample.c"), local / "src/sample.c")
            self.assertIsNone(project_build_path(cwd, guest, tree, "../../foreign.c"))
            self.assertIsNone(project_build_path(cwd, guest, guest, "../src/sample.c"))
            facts = {"build_roots": {cwd: guest}, "source_roots": {cwd: tree}}
            self.assertTrue(source_prefix_matches(facts, cwd, local / "src/sample.c", "/fixture-guest/package/src/sample.c"))
            self.assertFalse(source_prefix_matches(facts, cwd, local / "src/sample.c", "/fixture-guest/package/src/wrong.c"))
            self.assertEqual(entry_identity((cwd, local / "src/sample.c"), "symbol"), "../src/sample.c;symbol")

    def test_factory_selection_and_reopen(self):
        self.assertIs(core.select_profile_factory({"format": "profraw"}, None), ProfileInputs)
        self.assertIs(core.select_profile_factory({"format": "entry-v1"}, None), CollectedProfile)
        self.assertIs(core.select_profile_factory({"format": "temporal-capture-v1"}, None), CollectedProfile)
        data = object.__new__(core.Inputs)
        data.manifest, data.profile_factory, data.package = Path("target.json"), CollectedProfile, Path("package.json")
        with patch.object(core, "Inputs") as constructor:
            data.reopen()
        constructor.assert_called_once_with(data.manifest, CollectedProfile, package=data.package)

    def test_wrong_factory_and_profile_type(self):
        with self.assertRaisesRegex(ValueError, "factory disagree"):
            core.select_profile_factory({"format": "entry-v1"}, ProfileInputs)
        with self.assertRaisesRegex(ValueError, "unsupported profile"):
            core.select_profile_factory({"format": "unknown"}, None)
        with self.assertRaisesRegex(ValueError, "untyped profile"):
            core.select_profile_factory({"collector": "g"}, None)

    def test_entry_none_and_marker(self):
        none = "ENTRYv1 8 1000 1 0 0 bid\n0 0 1009 8\nEND 0"
        marker = "ENTRYv1 8 1000 2 0 1 bid\n0 0 1009 8\n1 1 100d c\nEND 0"
        self.assertEqual(parse_entry(none, 8, "bid", marker_expected=False)[2], [(0, 4105, 8)])
        self.assertEqual(len(parse_entry(marker, 8, "bid", marker_expected=True)[2]), 2)
        for record, phase in [(none, True), (marker, False), (none.replace("END 0", "END 1"), False),
                              (marker.replace("100d c", "1009 8"), True)]:
            with self.assertRaises(ValueError):
                parse_entry(record, 8, "bid", marker_expected=phase)

    def test_temporal_none_and_marker(self):
        self.assertEqual(before_marker([(1, ["f", "g"])], None), [(1, ["f", "g"])])
        self.assertEqual(before_marker([(1, ["f", "mark", "g"])], "mark"), [(1, ["f"])])
        for seq in [["f", "g"], ["mark", "f"], ["f", "mark", "mark"]]:
            with self.assertRaisesRegex(ValueError, "phase marker"):
                before_marker([(1, seq)], "mark")
        with self.assertRaisesRegex(ValueError, "NONE forbids"):
            phase_policy({"kind": "NONE", "symbol": "mark"})

    def test_provider_or_build_id_mismatch(self):
        bind_provider({"provider": "target/entry", "build_id": "one"}, "target/entry", "one")
        for row, predicate in [({"provider": "other/entry", "build_id": "one"}, "provider mismatch"),
                               ({"provider": "target/entry", "build_id": "two"}, "Build ID mismatch")]:
            with self.assertRaisesRegex(ValueError, predicate):
                bind_provider(row, "target/entry", "one")

    def test_stale_publication_receipt(self):
        with tempfile.TemporaryDirectory() as root:
            out = Path(root)
            folder = out / "generation"
            folder.mkdir()
            receipt = folder / "generation.json"
            write(receipt, {"status": "PASS", "generation_id": "x", "dependency_lock_sha256": "lock"})
            write(out / "active.json", {"state": "PUBLISHED", "generation_id": "x", "dependency_lock_sha256": "lock",
                                       "generation_sha256": hashlib.sha256(receipt.read_bytes()).hexdigest()})
            core.published_generation(out)
            write(receipt, {"status": "PASS", "generation_id": "y", "dependency_lock_sha256": "lock"})
            with self.assertRaisesRegex(ValueError, "differs from its publication"):
                core.published_generation(out)

    def test_ambiguous_exact_symbol_is_not_ranked(self):
        with patch("identity.owned_functions", side_effect=[
            ({"target": {("text", 4, 4), ("text", 12, 4)}}, {"target": set()}),
            ({"target": {("text", 8, 4)}}, {"target": set()}),
        ]):
            output, _, coverage = project(["target"], {}, {})
        self.assertEqual(output, [])
        self.assertEqual(coverage["categories"], {"AMBIGUOUS_EXACT_SYMBOL": 1})

    def test_package_path_workload_and_oracle_contract(self):
        with tempfile.TemporaryDirectory() as root:
            temp = Path(root)
            target = temp / "target.json"
            package = temp / "package.json"
            marker = {"kind": "NONE"}
            write(target, {"dso_name": "libtest.so.1",
                           "profile": {"phase_event": marker, "workloads": [{"scenario": "run", "repetitions": 1}]}})
            oracle = {"argv": [sys.executable, "-c", "import sys; print(sys.argv[1])", "{artifact}"],
                      "expected_stdout_sha256": hashlib.sha256(b"/isolated/libtest.so.1\n").hexdigest()}
            request = {"schema": "arm-orderfile-package-v1", "package": "test", "target": descriptor(target),
                       "install_path": "/usr/lib/libtest.so.1", "workloads": [{"scenario": "run", "repetitions": 1, "argv": ["run"]}],
                       "phase_event": marker, "oracle": oracle}
            write(package, request)
            self.assertEqual(package_inputs(package)[0], target)
            self.assertEqual(run_oracle(oracle, Path("/isolated/libtest.so.1"), temp), b"/isolated/libtest.so.1\n")
            with self.assertRaisesRegex(ValueError, "oracle failed"):
                run_oracle(oracle, Path("/wrong/libtest.so.1"), temp)
            request["workloads"][0]["repetitions"] = 2
            write(package, request)
            with self.assertRaisesRegex(ValueError, "workload or phase"):
                package_inputs(package)


if __name__ == "__main__":
    unittest.main()
