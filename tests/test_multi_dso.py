"""Synthetic process traces exercise multi-DSO attribution and fallback."""
import hashlib
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "workflow/generic"))
from entry_profile import parse_entry
from multi_dso import Load, run_targets, split_entry, split_entry_files, temporal_files
from provenance import descriptor, read


class MultiDsoTests(unittest.TestCase):
    def setUp(self):
        self.a = Load("liba.so.1", "aa", 0x1000, ((0x100, 0, 0x200),))
        self.b = Load("libb.so.1", "bb", 0x4000, ((0x100, 0, 0x200),))
        self.events = [{"ordinal": i, "pc": pc, "phase": phase, "build_id": build_id}
                       for i, (pc, phase, build_id) in enumerate(
                           [(0x1105, 0, "aa"), (0x4109, 0, "bb"), (0x110d, 1, "aa")])]

    def test_interleaving_and_phase(self):
        self.assertEqual(split_entry(self.events, [self.a, self.b], True),
                         {"liba.so.1": [(0, 0x1105, 0x104), (1, 0x110d, 0x10c)],
                          "libb.so.1": [(0, 0x4109, 0x108)]})

    def test_exact_v1_partition_round_trip(self):
        with TemporaryDirectory() as output:
            process = {"pid": 42, "dropped": 0, "phase": 1, "events": self.events}
            folder = Path(output) / "projected"
            artifacts = split_entry_files(folder, 42, process, [self.a, self.b], True)
            for load in (self.a, self.b):
                path = Path(artifacts[load.soname]["path"])
                _, bias, trace = parse_entry(path.read_text(), 42, load.build_id, marker_expected=True)
                self.assertEqual(bias, load.bias)
                self.assertEqual(trace, split_entry(self.events, [self.a, self.b], True)[load.soname])

    def test_wrong_provider(self):
        self.events[0]["build_id"] = self.b.build_id
        with self.assertRaisesRegex(ValueError, "address owner"):
            split_entry(self.events, [self.a, self.b], True)

    def test_wrong_build_id(self):
        wrong = Load("libb.so.1", "ff", self.b.bias, self.b.segments)
        with self.assertRaisesRegex(ValueError, "Build ID"):
            split_entry(self.events, [self.a, wrong], True)

    def test_protection_for_unowned_ambiguous_and_replayed_pc(self):
        self.events[0]["pc"] = 0x3005
        with self.assertRaisesRegex(ValueError, "outside proven loads"):
            split_entry(self.events, [self.a, self.b], True)
        self.events[0]["pc"] = 0x1105
        overlap = Load("libb.so.1", "bb", self.a.bias, self.a.segments)
        with self.assertRaisesRegex(ValueError, "ambiguous ownership"):
            split_entry(self.events, [self.a, overlap], True)
        self.events[2]["pc"] = self.events[0]["pc"]
        with self.assertRaisesRegex(ValueError, "repeated"):
            split_entry(self.events, [self.a, self.b], True)

    def test_temporal_inventory_is_per_process(self):
        with TemporaryDirectory() as output:
            parent = Path(output).resolve()
            providers = {}
            for bid in ("aa", "bb"):
                path = parent / f"{bid}-42.profraw"
                path.write_bytes(b"SYNTHETIC_TEST_FIXTURE" + bid.encode())
                providers[bid] = descriptor(path)
            self.assertEqual(set(temporal_files(parent, providers, ["aa", "bb"], 42)), {"aa", "bb"})
            with self.assertRaisesRegex(ValueError, "provider mismatch"):
                temporal_files(parent, {"bb": providers["aa"], "aa": providers["bb"]}, ["aa", "bb"], 42)
            (parent / "ff-42.profraw").write_bytes(b"SYNTHETIC_TEST_FIXTURE")
            with self.assertRaisesRegex(ValueError, "unexpected or missing"):
                temporal_files(parent, providers, ["aa", "bb"], 42)

    def test_target_failure_does_not_cancel_other_target(self):
        with TemporaryDirectory() as output:
            parent = Path(output)
            baseline = parent / "baseline"
            baseline.write_bytes(b"SYNTHETIC_TEST_FIXTURE")
            failed = SimpleNamespace(release={"elf": baseline})
            passing = SimpleNamespace()
            def action(target, lane):
                if target is failed:
                    raise ValueError("missing proof")
                return {"status": "PASS", "selection": "CANDIDATE"}
            rows = run_targets({"liba.so.1": failed, "libb.so.1": passing}, parent, action)
            self.assertEqual(rows["liba.so.1"]["selection"], "BASELINE")
            self.assertEqual(rows["liba.so.1"]["artifact"]["sha256"], hashlib.sha256(b"SYNTHETIC_TEST_FIXTURE").hexdigest())
            self.assertEqual(read(parent / "libb.so.1/TARGET.json")["selection"], "CANDIDATE")


if __name__ == "__main__":
    unittest.main()
