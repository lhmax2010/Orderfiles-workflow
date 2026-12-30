import runpy
from pathlib import Path
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "tools/retained-comparison/compare_workflows.py"
compare = runpy.run_path(str(SOURCE))["compare"]
BASE = {"package": "scoped-lib", "experiment": "frozen-1", "machine": "worker-A",
        "release_closure": "distinct-closure", "workload": "held-out", "category": "device",
        "metric": "wall_ms", "arm": "google", "pair": "block-01", "value": 95,
        "evidence": "frozen/metrics.tsv:row-20"}


def report(*rows):
    return {"schema": "workflow-comparison-v1", "records": rows, "scopes": [BASE]}


class WorkflowComparison(unittest.TestCase):
    def test_identical_scope_pairs_preserving_actual_data(self):
        second = dict(BASE, arm="llvm-native", value=99)
        rows = compare([report(BASE, second)])
        row = next(row for row in rows if row["metric"] == "wall_ms")
        self.assertEqual(row["paired_native_minus_google"], 4)
        self.assertEqual(row["pair_n"], 1)
        self.assertEqual(row["observations"], [BASE, second])
        self.assertEqual(next(row for row in rows if row["metric"] == "cycles")["status"], "NOT_MEASURED")

    def test_incomparable_machine_closure_and_workload_remain_separate(self):
        for field in ("machine", "release_closure", "workload"):
            with self.subTest(field=field):
                rows = compare([report(BASE, dict(BASE, arm="llvm-native", **{field: "different"}))])
                self.assertEqual([row["pair_n"] for row in rows if row["metric"] == "wall_ms"], [0, 0])

    def test_empty_scope_keeps_unknown_metrics(self):
        rows = compare([report()])
        self.assertTrue(all(row["status"] == "NOT_MEASURED" and row["observations"] == [] for row in rows))

    def test_invalid_receipts_are_rejected(self):
        for extra in [{"value": float("nan")}, {"machine": "UNKNOWN"},
                      {"category": "invalid"}, {"evidence": ""}, {"value": True}]:
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                compare([report(dict(BASE, **extra))])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            compare([report(BASE, BASE)])
