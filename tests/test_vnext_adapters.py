"""Host-only checks for the runner's registered adapter contract."""
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools/package-capture"))
from adapters import adapter_for, registry, role_files, validate_adapter, workloads_for
from oracle import main as oracle_cli, run_workloads


class AdapterTests(unittest.TestCase):
    def test_checked_registry_and_unknown_adapter(self):
        for key in ("ffmpeg", "eina"):
            self.assertEqual(adapter_for(key).NAME, key)
        with self.assertRaisesRegex(ValueError, "unknown package adapter"):
            adapter_for("unknown")
        self.assertIn("eina", registry())

    def test_incomplete_adapter_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "incomplete"):
            validate_adapter("fixture", SimpleNamespace(NAME="fixture"))

    def test_unsafe_and_duplicate_workloads_are_rejected(self):
        for items in ([{"scenario": "../escape", "repetitions": 1}],
                      [{"scenario": "valid", "repetitions": 1}] * 2):
            adapter = SimpleNamespace(workload_set=lambda _: items)
            with self.assertRaises(ValueError):
                workloads_for(adapter, Path("."))

    def test_unowned_or_missing_role_payload_fails(self):
        with TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "missing or unowned"):
                role_files(adapter_for("eina"), Path(directory))

    def test_dynamic_oracle_dispatches_adapter_results(self):
        from provenance import descriptor
        with TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / "program"
            executable.touch()
            adapter = SimpleNamespace(SONAME="libfixture.so",
                                      workload=lambda *args: ([executable], lambda: "result"),
                                      oracle_result=lambda item, digest: {"result": digest})
            with patch("oracle.process") as process:
                self.assertEqual(run_workloads(adapter, descriptor(executable), [{"scenario": "fixture"}],
                                                root/"qemu", root, root/"library", root/"oracle"),
                                 [{"result": "result"}])
                self.assertEqual(process.call_args.args[3], "libfixture.so")


    def test_cli_uses_registered_adapter_for_libraries_and_workloads(self):
        from provenance import descriptor, write

        with TemporaryDirectory() as directory:
            root = Path(directory)
            qemu = root / "qemu"
            qemu.touch()
            config = root / "oracle.json"
            data = {"package": "fixture", "program": {}, "runtime": str(root),
                    "qemu": descriptor(qemu), "workloads": [{"scenario": "sample"}]}
            write(config, data)
            libraries = (root / "extra",)
            adapter = SimpleNamespace(libraries=lambda observed: libraries if observed == data else ())
            argv = ["oracle.py", "--config", str(config), "--artifact", str(root / "lib"),
                    "--evidence", str(root / "evidence")]
            with (patch.object(sys, "argv", argv), patch("oracle.adapter_for", return_value=adapter),
                  patch("oracle.run_workloads", return_value=[]) as execute, patch("builtins.print")):
                oracle_cli()
            self.assertIs(execute.call_args.args[0], adapter)
            self.assertEqual(execute.call_args.kwargs["libraries"], libraries)
