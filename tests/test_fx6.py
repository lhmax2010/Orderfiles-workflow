"""Regressions for mismatched deployment, mutable captures and strict device receipts."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cli import stage_action
from collect import run_scene
from device_release import verify_held_out
from measurement_gate import verify_in_boot
from physical import run_in_boot
from provenance import descriptor, digest, read, sha, write
from release_device import deployment_plan
from test_device_v12 import locks_for, mock_in_boot, service_restart_fixture
from test_fx1_device_release import NAME, ReleaseFixture, put
from verify_device_receipts import ENTRY_STAGES, STAGES, original, verify
from workload import compiler_command


class ReceiptBindings(unittest.TestCase):
    def test_route_only_change_stops_before_candidate_install(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = ReleaseFixture(root)
            f.prepare()
            source = Path(f.site["device_capture_receipts"]["entry"])
            capture = descriptor(source)
            training = {"status": "PASS", "stage": "entry"}
            collected = {"status": "PASS", "route": "entry", "training_sha256": digest(training),
                         "device_capture": capture, "TRAIN": {"device_capture": capture},
                         "HELD_OUT": {"device_capture": capture}}
            bound = {"route": "entry", "training_sha256": digest(training), "collected_sha256": digest(collected)}
            data = {"profile": f.profile, "site": f.site, "baseline": f.base, "training": training,
                    "collected": collected, "generated": {"device_run": bound},
                    "release": {**f.rel, "device_run": bound}}
            bundle = {key: descriptor(put(root, key + ".json", value)) for key, value in data.items()}
            candidate = put(root, "deployment.json", {"route": "temporal", "groups": [bundle],
                                                     "capture_sha256": capture["sha256"]})
            with self.assertRaisesRegex(ValueError, "route, training and collection receipts"):
                deployment_plan(candidate, {})

    def test_collect_uses_same_parsed_receipt_when_file_replaced_between_scenes(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = ReleaseFixture(root)
            f.prepare()
            source = Path(f.site["device_capture_receipts"]["entry"])
            original_sha = sha(source)
            changed = read(source)
            changed["capture"]["boot_id"] = "unrelated-boot"
            changed["capture"]["scenes"]["HELD_OUT"][0]["pid"] = 456
            seen = []

            def swap(*args, **kwargs):
                seen.append(kwargs["device_capture"][1])
                result = run_scene(*args, **kwargs)
                if args[4] == "TRAIN":
                    write(source, changed)
                return result

            with (patch("collect.run_scene", side_effect=swap),
                  patch("collect.entry_partition", return_value={NAME: descriptor(root/"capture.entry")})):
                result = stage_action("collect", f.profile, f.site, "entry", root,
                                      {"baseline": (f.base, None), "train": (f.base, None)})
            self.assertIs(seen[0], seen[1])
            self.assertEqual(result["device_capture"]["sha256"], original_sha)
            self.assertNotEqual(sha(source), original_sha)
            for scene in ("TRAIN", "HELD_OUT"):
                self.assertEqual(result[scene]["device_capture"], result["device_capture"])
                self.assertNotIn("456", result[scene]["runs"][0]["processes"])

    def test_shared_candidate_validator_rejects_empty_train_and_wrong_order(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = ReleaseFixture(root)
            f.prepare()
            data = read(root/"held-out.json")
            workload = f.profile["workloads"]["HELD_OUT"]
            render = lambda ref: Path(ref["path"]).read_text()
            verify_held_out(data, workload, f.golden, "candidate", render)
            for change in ({"launches": []}, {"scene": "TRAIN"}, {"launches": data["launches"][::-1]}):
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, "candidate HELD_OUT"):
                    verify_held_out({**data, **change}, workload, f.golden, "candidate", render)
            with self.assertRaisesRegex(ValueError, "render and exit"):
                verify_held_out(data, workload, f.golden, "candidate", lambda ref: "no first frame")

    def test_strict_original_bytes_match_the_recorded_digest(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"originals").mkdir()
            source = put(root/"originals", "raw", {"scene": "HELD_OUT"})
            expected = sha(source)
            fixed = root/"originals"/expected
            fixed.write_bytes(source.read_bytes())
            self.assertEqual(original(root, expected), source.read_bytes())
            write(fixed, {"scene": "TRAIN"})
            with self.assertRaisesRegex(ValueError, "original receipt bytes differ"):
                original(root, expected)

    def test_resealing_export_only_does_not_change_original(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"originals").mkdir()
            data = {"stock": {"uid": 5001}}
            first = put(root, "entry-admission.json", data)
            raw = b'{"uid": 5001}\n'
            pin = sha256(raw).hexdigest()
            (root/"originals"/pin).write_bytes(raw)
            write(first, {"stock": {"uid": 0}})
            rows = [{"stage": stage} for stage in ENTRY_STAGES + STAGES]
            rows[0].update(input_sha256=None, output_sha256=sha(first),
                           original_receipts_sha256={"stock": pin})
            put(root, "index.json", {"schema": "orderfile-device-receipt-export-v2", "stages": rows})
            with self.assertRaisesRegex(ValueError, "exported receipt differs from original"):
                verify(root, root/"signed")

    def test_full_mode_refuses_cold_sample_missing_approved_restart(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            adapter = mock_in_boot(root)
            output = root/"run"
            with patch("physical.restart_service", side_effect=service_restart_fixture):
                run_in_boot(adapter, output, locks_for(root), ("A", "G"), trials=1)
            index = output/"in-boot-evidence.json"
            carrier = read(index)
            first = carrier["arms"][0]
            trials = Path(first["trials"]["path"])
            initial = read(trials)
            for bad in (None, {**initial[0]["service_restart"], "unit": "unapproved.service"}):
                changed = [{**initial[0], "service_restart": bad}, *initial[1:]]
                write(trials, changed)
                first["trials"] = descriptor(trials)
                write(index, carrier)
                with self.assertRaisesRegex(ValueError, "restart of the approved service"):
                    verify_in_boot(output)

    def test_env_shell_and_direct_shell_have_same_decision(self):
        shell = ["sh", "-c", "hidden-tool -c fixture.c"]
        for argv in (shell, ["env", *shell]):
            with self.assertRaisesRegex(ValueError, "shell recipe cannot be proved"):
                compiler_command({}, argv)
        allowed = ["sh", "-ec", "cc t.c $(pkg-config --cflags glib-2.0)"]
        self.assertEqual(compiler_command({"cc": "a"*64}, allowed),
                         compiler_command({"cc": "a"*64}, ["/usr/bin/env", "--", *allowed]))
        for argv in (["python3", "driver.py"], ["env", "PATH=.", *shell], ["/of-tools/cp", "a", "b"]):
            with self.assertRaises(ValueError):
                compiler_command({}, argv)
