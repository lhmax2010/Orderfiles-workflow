"""Offline tests for the fresh device pilot handoff and six-trial smoke."""
from contextlib import contextmanager
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"workflow"/"v12"), str(ROOT/"tools")]

from device_handoff import retain_release
from measurement_gate import verify_in_boot
from physical import run_in_boot
from provenance import descriptor, digest, read, write
from test_device_v12 import locks_for, mock_in_boot
from verify_device_receipts import verify_entry


class PilotTests(unittest.TestCase):
    def test_retained_release_requires_same_order_bytes_and_policy(self):
        with TemporaryDirectory() as path:
            root = Path(path)
            order = root/"lib.so.order"
            manifest = root/"target.json"
            retained = root/"release.json"
            order.write_text("measured_name\n")
            manifest.write_text("{}\n")
            old = {"order_sha256": descriptor(order)["sha256"], "manifest_sha256": "a"*64,
                   "modes": {"strict_total_limit": True}, "naming_proof": None}
            write(retained, {"status": "PASS", "stage": "release", "order_contracts": {"lib.so": old}})
            corresponding = {"selection": "ORDERED", "order": descriptor(order), "target": descriptor(manifest)}
            fresh = {"targets": {"lib.so": corresponding}, "device_run": {"route": "entry"}}
            with patch("device_handoff.order_contract", return_value={**old, "manifest_sha256": "b"*64}) as contract:
                result = retain_release(root, fresh, descriptor(retained))
                self.assertEqual(result["device_run"], fresh["device_run"])
                self.assertEqual(result["retained_build"], descriptor(retained))
                self.assertEqual(read(retained)["order_contracts"]["lib.so"], old)
                for changed in ({"order_sha256": "c"*64}, {"modes": {"strict_total_limit": False}}):
                    contract.return_value = {**old, **changed}
                    with self.assertRaisesRegex(ValueError, "build a new Release"):
                        retain_release(root, fresh, descriptor(retained))

    def test_smoke_has_two_boots_and_scoped_service_restart(self):
        with TemporaryDirectory() as path:
            root = Path(path)
            adapter = mock_in_boot(root)
            restarts = []
            active = []
            @contextmanager
            def service_window(folder, boot):
                active.append(boot)
                try:
                    yield
                finally:
                    active.pop()
            adapter.service_window.side_effect = service_window

            def restart(board, unit, comm, boot):
                self.assertEqual(active, [boot])
                restarts.append(boot)
                return {"unit": unit, "boot_id": boot, "before": {"pid": 10, "start_ticks": 100},
                        "after": {"pid": 11, "start_ticks": 101}}
            with patch("physical.restart_service", side_effect=restart):
                rows = run_in_boot(adapter, root/"run", locks_for(root), ("A", "G"), smoke=True)
            self.assertEqual(restarts, ["arm-A", "arm-G"])
            self.assertEqual(len(rows), 6)
            self.assertEqual(verify_in_boot(root/"run"), 6)
            self.assertFalse((root/"run/summary.json").exists())
            path = root/"run/in-boot-evidence.json"
            bad = read(path)
            bad["smoke"]["cold"] = 2
            write(path, bad)
            with self.assertRaisesRegex(ValueError, "incorrect smoke"):
                verify_in_boot(root/"run")

    def test_entry_export_binds_fresh_capture_and_recovery_boot(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            hook = {"root_mount": "ro", "uid": 5001}
            source = {"boot_id": "admission", **hook}
            restored = {"boot_id": "entry-restored", **hook}
            raw = {"route": "entry", "capture": {"route": "entry", "boot_id": "entry-boot",
                    "scenes": {scene: [{"boot_id": "entry-boot", "normal_exit": True}] for scene in ("TRAIN", "HELD_OUT")},
                    "providers": {"x.so": "provider"}}}
            def record(name, value):
                p = root/(name+".json")
                write(p, value)
                return descriptor(p)
            raw["stock"] = record("stock", source)
            raw["restoration"] = record("restored", restored)
            files = {"example": ["/usr/lib/libexample.so\t-rwxr-xr-x\t"]}
            rpm_plan = {"example": {}}
            raw["rpm_inventory"] = record("rpm-inventory", files)
            entry = record("entry", raw)
            training = {"stage": "entry", "status": "PASS"}
            collected = {"route": "entry", "status": "PASS", "training_sha256": digest(training),
                         "device_capture": entry, "TRAIN": {"device_capture": entry}, "HELD_OUT": {"device_capture": entry}}
            binding = {"route": "entry", "training_sha256": digest(training), "collected_sha256": digest(collected)}
            docs = {"training": training, "collected": collected, "generated": {"device_run": binding},
                    "release": {"device_run": binding}}
            refs = {role: record(role, value) for role, value in docs.items()}
            stages = {"entry-admission": {"stock": source}, "entry-restoration": {"stock": restored},
                      "entry-deployment": {"inventory": files,
                                           "plan": {"route": "entry", "targets": {"x.so": {"link": "provider"}},
                                                    "stock_rpms": rpm_plan, "training_rpms": rpm_plan}},
                      "train": {"capture": raw}, "admission": {"stock": restored},
                      "deployment": {"plan": {"route": "entry", "boot_id": restored["boot_id"],
                                               "capture_sha256": entry["sha256"]}},
                      "validate": {"p": {"inputs": binding}},
                      "generate": {"p/"+role: data for role, data in docs.items()}, "signing": {"p/plan": refs}}
            inventory = {"entry-admission": {"stock": raw["stock"]["sha256"]},
                         "entry-restoration": {"stock": raw["restoration"]["sha256"]},
                         "entry-deployment": {"inventory": raw["rpm_inventory"]["sha256"]},
                         "train": {"capture": entry["sha256"]},
                         "generate": {"p/"+role: pin["sha256"] for role, pin in refs.items()}}
            verify_entry(stages, inventory)
            stages["admission"] = {"stock": source}
            with self.assertRaisesRegex(ValueError, "subsequent candidate admission differ"):
                verify_entry(stages, inventory)
