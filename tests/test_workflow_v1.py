"""Regression tests for the public package contract, resume chain and disclosure boundary."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "workflow/v1"), str(ROOT / "workflow/generic")]
from cli import execute, state, summary, where
from native_link import select_variant
from profile import load, match_target
from provenance import write
from rpm_policy import POLICY, backup, restore


class WorkflowV1(unittest.TestCase):
    def test_profiles_and_variants(self):
        for path in (ROOT / "workflow/v1/profiles").glob("*.json"):
            data = load(path)
            self.assertTrue(data["targets"])
        glib = load(ROOT / "workflow/v1/profiles/glib-kdbus.json")
        output = "glib2-2.80.5/_build_kdbus/gio/libgio-2.0.so.0.8000.5"
        self.assertEqual(match_target(glib["targets"], output), ("libgio-2.0.so.0", "kdbus", True))
        self.assertFalse(match_target(glib["targets"], output.replace("_build_kdbus", "_build"))[2])

    def test_product_selection_requires_unique_payload(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp) / "elf"
            p.write_bytes(b"fixture")
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                select_variant(p, {"one": p, "two": p}, "one")

    def test_resume_stable_across_new_resource_sample(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            def run(stage):
                return execute(root, {}, {}, "entry", stage, "context", "profile", None)
            values = [{"status": "PASS", "checks": {"resources": 11}},
                      {"status": "PASS", "links": {}, "rpms": {}},
                      {"status": "PASS", "checks": {"resources": 12}}]
            with patch("cli.stage_action", side_effect=values) as action:
                for stage in ("preflight", "baseline", "preflight", "baseline"):
                    self.assertEqual(run(stage), "PASS")
                self.assertEqual(action.call_count, 3)
            directory = where(root, "entry", "baseline")
            row = state(directory)
            row["reason"] = "/secret/host/custom-package"
            row["counts"]["secret"] = 42
            write(directory / "state.json", row)
            self.assertNotIn("secret", str(summary(root, ["entry"], "profile")))
            self.assertEqual(summary(root, ["entry"], "changed")[1]["status"], "STALE")

    def test_restore_hook_bytes(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy = root / POLICY[1:]
            policy.parent.mkdir()
            policy.write_bytes(b"original")
            rows = backup(root, root / "saved", [])
            policy.write_bytes(b"transaction side effect")
            restore(root, rows)
            self.assertEqual(policy.read_bytes(), b"original")
