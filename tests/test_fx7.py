"""RV-2d regression fixtures for the shared receipt and deployment gates."""

import ast
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cli import stage_action
from device_release import verify_device_release
from measurement_gate import verify_in_boot, verify_misses
from physical import run_in_boot
from provenance import descriptor, digest, parse_json, read, write
from release_device import deployment_plan
from test_device_v12 import locks_for, mock_in_boot, service_restart_fixture
from test_fx1_device_release import ReleaseFixture, put


class DeviceParity(unittest.TestCase):
    def test_foreign_deployment_boot_with_matching_snapshot_stops(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = ReleaseFixture(root)
            f.prepare()
            cap = descriptor(Path(f.site["device_capture_receipts"]["entry"]))
            training = {"status": "PASS", "stage": "entry"}
            collected = {"status": "PASS", "route": "entry", "training_sha256": digest(training),
                         "device_capture": cap, "TRAIN": {"device_capture": cap},
                         "HELD_OUT": {"device_capture": cap}}
            run = {"route": "entry", "training_sha256": digest(training), "collected_sha256": digest(collected)}
            members = {"profile": f.profile, "site": f.site, "baseline": f.base, "training": training,
                       "collected": collected, "generated": {"device_run": run},
                       "release": {**f.rel, "device_run": run}}
            refs = {key: descriptor(put(root, key+".json", value)) for key, value in members.items()}
            plan = put(root, "deploy.json", {"route": "entry", "boot_id": "other-stock-boot",
                                             "groups": [refs], "capture_sha256": cap["sha256"]})
            counterfactual = {**read(root/"stock-b.json"), "boot_id": "other-stock-boot"}
            with self.assertRaisesRegex(ValueError, "boot differs from capture stock restoration"):
                deployment_plan(plan, counterfactual)

    def test_collect_rejects_conflicting_duplicate_route_before_scenes(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = ReleaseFixture(root)
            f.prepare()
            path = Path(f.site["device_capture_receipts"]["entry"])
            path.write_bytes(b'{"route": "temporal", ' + path.read_bytes()[1:])
            with self.assertRaisesRegex(ValueError, "duplicate JSON key: route"):
                stage_action("collect", f.profile, f.site, "entry", root,
                             {"baseline": (f.base, None), "train": (f.base, None)})

    def test_shared_candidate_gate_checks_identity_exit_display_and_remount(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = ReleaseFixture(root)
            receipt = f.prepare()
            contract = read(receipt)

            def validate(path):
                # This digest resolver has the same contract as the private export reader.
                from provenance import artifact
                return verify_device_release(f.profile, f.site, f.base, f.rel, path,
                                             resolve=lambda ref: artifact(root, ref))

            self.assertEqual(validate(receipt)["status"], "PASS")
            for idx, (role, mutate, message) in enumerate((
                ("candidate", lambda d: d.update(serial="other-device", image="other-image"), "candidate differs in serial"),
                ("readiness", lambda d: d.update(image="other-image"), "candidate readiness differs in image"),
                ("held_out", lambda d: d["launches"][0].update(normal_exit=False), "render and exit not proved"),
                ("display", lambda d: d["cma_kib"].update(CmaFree=99), "display or CMA proof differs"),
                ("remount", lambda d: d.update(records=[{"source": "UNATTRIBUTED"}]), "unattributed remount"),
            )):
                with self.subTest(role=role):
                    item = read(Path(contract[role]["path"]))
                    mutate(item)
                    replacement = put(root, f"altered-{idx}.json", item)
                    plan = put(root, f"device-{idx}.json", {**contract, role: descriptor(replacement)})
                    with self.assertRaisesRegex(ValueError, message):
                        validate(plan)

    def test_offline_in_boot_rechecks_hooks_preparation_and_refills(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root/"run"
            adapter = mock_in_boot(root)
            with patch("physical.restart_service", side_effect=service_restart_fixture):
                run_in_boot(adapter, output, locks_for(root), ("A", "G"), trials=1)
            self.assertEqual(verify_in_boot(output), 4)
            index = output/"in-boot-evidence.json"
            original = read(index)
            write(index, {k: v for k, v in original.items() if k != "preparation"})
            with self.assertRaisesRegex(ValueError, "missing hook preparation receipt"):
                verify_in_boot(output)
            mutated = read(Path(original["arms"][0]["hook_observation"]["path"]))
            mutated["boot_id"] = "foreign"
            original["arms"][0]["hook_observation"] = descriptor(put(root, "other boot.json", mutated))
            write(index, original)
            with self.assertRaisesRegex(ValueError, "hook verification belongs to another boot"):
                verify_in_boot(output)

        refill = {"arm": "A", "boot_id": "boot", "cache": "cold", "slot": 1, "refill": False,
                  "reason": "PSS_WINDOW", "delay_ms": 6000}
        keys = {("A", "boot", "cold", 1)}
        verify_misses([refill], keys)
        with self.assertRaisesRegex(ValueError, "missing its initial"):
            verify_misses([], keys)
        misses = [{**refill, "slot": idx} for idx in (1, 2, 3)]
        with self.assertRaisesRegex(ValueError, "miss budget exceeded"):
            verify_misses(misses, {("A", "boot", "cold", idx) for idx in (1, 2, 3)})

    def test_json_read_rejects_duplicate_nested_receipt_field(self):
        text = b'{"release":{"status":"FAIL","status":"PASS"}}'
        with self.assertRaisesRegex(ValueError, "duplicate JSON key: status"):
            parse_json(text)
        with TemporaryDirectory() as tmp:
            plan = Path(tmp)/"plan.json"
            plan.write_bytes(text)
            with self.assertRaisesRegex(ValueError, "duplicate JSON key: status"):
                read(plan)

    def test_release_entrypoints_use_the_shared_json_loader(self):
        root = Path(__file__).resolve().parents[1]
        single_loader = "workflow/generic/provenance.py"
        paths = (p for category in ("workflow", "tools", "benchmark", "examples", "packages")
                 for p in (root/category).rglob("*") if p.is_file()
                 and (p.suffix == ".py" or p.name in {"cc-wrapper", "ld-wrapper"})
                 and "vendor" not in p.parts)
        bypasses = []
        for path in paths:
            key = path.relative_to(root).as_posix()
            if key == single_loader:
                continue
            for node in ast.walk(ast.parse(path.read_bytes(), filename=key)):
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and (
                        node.value.id == "json" and node.attr in {"load", "loads"}):
                    bypasses.append(key)
                if isinstance(node, ast.ImportFrom) and node.module == "json" and (
                        {name.name for name in node.names} & {"load", "loads"}):
                    bypasses.append(key)
        self.assertEqual(bypasses, [])
