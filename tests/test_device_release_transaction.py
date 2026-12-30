"""A headed Release keeps proof and restores stock even when rendering fails."""

from contextlib import nullcontext
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"workflow"/name) for name in ("v12", "v1", "generic")]
from profile import load
from provenance import descriptor, digest, read, write
from release_device import capture_candidate, report_release
from stages import device_report_inputs, device_run_inputs

FILE = "/usr/lib/libdemo.so"
APPS = ["org.example.viewer", "org.example.settings"]


class ReleaseTransactionTests(unittest.TestCase):
    def fixture(self, folder, *, render=True):
        t = Mock()
        host = folder/"bundle.rpm"
        host.write_bytes(b"rpm")
        warm = folder/"warm.json"
        warm.write_text("{}")
        log = folder/"dlog"
        log.write_text("real fixture")
        rpms = {"demo": descriptor(host)}
        state = {"boot_id": "stock", "uid": 5001, "root_mount": "ro",
                 "root_mount_line": "disk / ext4 ro 0 0", "serial": "fixture", "image": "fixture",
                 "apps": ["resident"], "packages": {"demo": "1"}, "rpm_verify": {"demo": []},
                 "hooks": {"roots": {}, "links": {}, "entries": {}}, "elf": {FILE: ["A", {}]},
                 "failed_units": [], "config_dirs": []}
        proof = {"boot_id": "candidate", "failed_units": [], "status": "BASELINE"}
        candidate = {**state, "elf": {FILE: ["G", {}]}, "boot_id": "candidate"}
        order = []
        location = {"boot": "stock"}
        t.sdb._identity_error = None
        t.sdb.read.side_effect = lambda cmd: FILE if cmd.startswith("readlink") else ""
        t.sdb.identity.side_effect = lambda: {"boot_id": location["boot"], "uid": 5001}
        t.sdb.elevated.side_effect = lambda: nullcontext()
        t.read_window.side_effect = lambda *args, **kwargs: nullcontext()
        t.sdb.file_hash.return_value = rpms["demo"]["sha256"]
        def admit(_, out, *, release):
            write(out/"rpm-file-inventory.json", {"demo": [FILE + "\t-rwxr-xr-x\t"]})
            return state

        t.admit_and_backup.side_effect = admit
        t.remounts = {}
        t.unexpected_remount = t.unexpected_boot = False
        t.expected_mount.return_value = "ro"
        t.base = "/opt/work"
        t.rpm_names = ["demo"]
        t.stock_reader.return_value = candidate

        def boot(out, mode, expected):
            location["boot"] = "candidate"
            for file in ("instrumented-display.json", "instrumented-remounts.json"):
                (out/file).write_text("{}")
            ready = {**candidate, "privilege_checker": proof, "failed_unit_policy": "BASELINE"}
            write(out/"instrumented-readiness.json", ready)
            return ready

        def observe(app, _, *, launch):
            order.append(app)
            if not render:
                raise ValueError("held-out render missing")
            return {"app_id": app, "pid": 100+len(order), "boot_id": "candidate",
                    "normal_exit": launch, "frame_log": descriptor(log)}

        def restore(*args):
            location["boot"] = "restored"
            return {**state, "boot_id": "restored"}

        t.reboot.side_effect = boot
        t.observe.side_effect = observe
        t.restore_and_verify.side_effect = restore
        plan = {"boot_id": "stock", "display_baseline": {}, "remaining_boot_retries": 3,
                "workload": {"argv": ["/usr/bin/app_launcher", "-s", *APPS], "repetitions": 1},
                "oracle": digest(sorted(APPS)), "paths": {FILE: FILE}, "route": "entry",
                "warm_hooks": descriptor(warm), "warm": {"archive": warm, "hooks": state["hooks"]},
                "stock_rpms": rpms, "training_rpms": rpms, "group": [], "hooks": [],
                "targets": {"libdemo.so": {"path": FILE, "training_sha256": "G", "build_id": "g"}}}
        return t, plan, order

    def test_launches_in_order_and_restores_before_emitting_receipt(self):
        with TemporaryDirectory() as tmp:
            home = Path(tmp)
            adapter, plan, order = self.fixture(home)
            out = home/"device"
            with (patch("release_device.restore_warm_hooks"), patch("release_device.audit_display"),
                  patch("release_device.scan_remounts"), patch("release_device.audit_admin", return_value=nullcontext())):
                receipt = capture_candidate(adapter, plan, out)
            self.assertEqual(order, APPS)
            self.assertEqual(read(out/"held-out.json")["stdout_sha256"], plan["oracle"])
            self.assertEqual(read(out/"restoration.json")["boot_id"], "restored")
            self.assertEqual(receipt["reboot_retries"], 0)
            adapter.restore_and_verify.assert_called_once()

    def test_failed_render_restores_and_cannot_emit_held_out(self):
        with TemporaryDirectory() as tmp:
            home = Path(tmp)
            adapter, plan, order = self.fixture(home, render=False)
            out = home/"device"
            with (patch("release_device.restore_warm_hooks"), patch("release_device.audit_display"),
                  patch("release_device.scan_remounts"), patch("release_device.audit_admin", return_value=nullcontext()),
                  self.assertRaisesRegex(ValueError, "render missing")):
                capture_candidate(adapter, plan, out)
            self.assertEqual(order, APPS[:1])
            self.assertFalse((out/"held-out.json").exists())
            self.assertEqual(read(out/"restoration.json")["boot_id"], "restored")

    def test_report_resumes_from_revalidated_device_receipt(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            profile_source = ROOT/"examples/v12/dali3.json"
            profile = load(profile_source)
            def document(name, data):
                file = folder/f"{name}.json"
                write(file, data)
                return file

            base, generated, release = {"base": True}, {"generated": True}, {"links": {"lib.so": {}}}
            training = {"status": "PASS", "stage": "entry"}
            collected = {"status": "PASS", "route": "entry", "training_sha256": digest(training),
                         "TRAIN": {}, "HELD_OUT": {}}
            generated["device_run"] = release["device_run"] = device_run_inputs("entry", training, collected)
            oracle = {"status": "PASS"}
            checked = {"status": "PASS", "native_status": "PASS", "device_oracle": oracle,
                       "inputs": device_report_inputs(profile, base, generated, release, "entry", training, collected),
                       "targets": {"lib.so": {}}}
            refs = {"profile": descriptor(profile_source), "route": "entry"}
            for key, item in (("site", {}), ("baseline", base), ("generated", generated),
                              ("release", release), ("training", training), ("collected", collected), ("validation", checked)):
                refs[key] = descriptor(document(key, item))
            plan = document("plan", refs)
            receipt = document("device", {"route": "entry"})
            pages = [{"target": "lib.so", "scene": scene, "status": "MEASURED"} for scene in ("TRAIN", "HELD_OUT")]
            with (patch("device_release.verify_device_release", return_value=oracle) as verify,
                  patch("stages.validate") as repeat, patch("stages.page_stats", return_value=pages)):
                self.assertEqual(report_release(plan, receipt, folder/"out")["status"], "PASS")
                repeat.assert_not_called()
                self.assertEqual(verify.call_count, 1)
                self.assertEqual(read(folder/"out/validation.json"), checked)
                self.assertTrue((folder/"out/sign-plan.json").is_file())
                wrong_train = {**training, "stage": "temporal"}
                wrong_collect = {**collected, "route": "temporal", "training_sha256": digest(wrong_train)}
                altered = document("other-route", {**refs, "training": descriptor(document("other-train", wrong_train)),
                                                   "collected": descriptor(document("other-collect", wrong_collect))})
                with self.assertRaisesRegex(ValueError, "receipts do not bind"):
                    report_release(altered, receipt, folder/"wrong-route")
                with patch("stages.page_stats", return_value=[{**pages[0], "status": "UNOBSERVED"}, pages[1]]):
                    with self.assertRaisesRegex(ValueError, "UNOBSERVED"):
                        report_release(plan, receipt, folder/"unobserved")
                self.assertFalse((folder/"unobserved/sign-plan.json").exists())
                with patch("device_release.verify_device_release", return_value={"status": "FAIL"}):
                    with self.assertRaisesRegex(ValueError, "validation differs"):
                        report_release(plan, receipt, folder/"rejected")
