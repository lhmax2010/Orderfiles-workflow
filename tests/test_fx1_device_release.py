"""Drive the device-sdb release workflow with mock transport receipts."""

from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import os
import sys
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"workflow"/name) for name in ("v12", "v1", "generic")]
from cli import stage_action
from device_release import SCHEMA, verify_device_release
from profile import load
from provenance import descriptor, digest, read, sha, write
from signing import sign
from stages import policy_modes

NAME = "libdali3-core.so.3"
INSTALLED = "/usr/lib/" + NAME
APPS = ("org.example.a", "org.example.b")


def put(root, name, value):
    p = root/name
    write(p, value)
    return p


class ReleaseFixture:
    def __init__(self, folder):
        self.folder = folder
        self.sdk = Mock()
        self.profile = load(ROOT/"examples/v12/dali3.json")
        self.profile["workloads"]["TRAIN"]["argv"] = ["/usr/bin/app_launcher", "-s", *APPS]
        self.profile["workloads"]["HELD_OUT"]["argv"] = ["/usr/bin/app_launcher", "-s", *reversed(APPS)]
        self.order = folder/"generated.order"
        self.order.write_text("render\n")
        self.target = put(folder, "target.json", {"dso_name": NAME, "strict_total_limit": True,
                                               "alias_groups": True, "comdat_prevailing": True,
                                               "exclusion_policy": "exclude-and-record-v1"})
        self.before_file, self.release_file = folder/"before.so", folder/"release.so"
        self.before_file.write_bytes(b"A")
        self.release_file.write_bytes(b"G")
        rpm = folder/"release.rpm"
        rpm.write_bytes(b"candidate RPM")
        self.mark = "a"*40
        self.golden = digest(sorted(APPS))
        self.elf_before = {INSTALLED: [sha(self.before_file), {"access": "_"}]}
        scope = {"elf": descriptor(self.before_file), "map": descriptor(self.before_file),
                 "closure": descriptor(self.before_file)}
        baseline_link = {"side": scope, "packaged_elf": descriptor(self.before_file), "variant": "product",
                         "deployment": {"packaged_build_id": self.mark}}
        self.base = {"source": "source", "config_sha256": "config", "links": {NAME: baseline_link},
                     "workload_tools": {}, "oracle": {s: {"stdout_sha256": self.golden} for s in ("TRAIN", "HELD_OUT")}}
        self.rel = {"status": "PASS", "source": "source", "config_sha256": "config",
                    "rpms": {"example": descriptor(rpm)}, "links": {
                        NAME: {**baseline_link, "packaged_elf": descriptor(self.release_file)}}}
        self.inputs = SimpleNamespace(name=NAME, policy_modes=policy_modes(self.profile),
                                      exclusion_policy=True, non_inline_limit=2, alias_exclusions=False,
                                      comdat_prevailing=False, manifest=self.target)
        self.site = {"source": str(folder), "libdir": "usr/lib", "device_display_mode": "1920x1080", "device_capture_receipts": {},
                     "device_release_receipts": {}}

    def snapshot(self, tag, digest_value, *, after=False):
        proof = {"boot_id": tag, "failed_units": [], "status": "BASELINE"}
        self.sdk.read.return_value = digest_value
        elf = {INSTALLED: [self.sdk.read("read candidate or stock SHA"), {"access": "_"}]}
        return {"serial": "mock", "image": "mock", "boot_id": tag, "uid": 5001, "root_mount": "ro",
                "root_mount_line": "disk / ext4 ro 0 0", "apps": ["resident"] if after else {"resident": [15]},
                "resident_app_pid_counts": {"resident": 1}, "packages": {"example": "example-1"},
                "elf": elf, "rpm_verify": {"example":{"rc":0}}, "hooks":{"entries": {}},
                "failed_units": [], "privilege_checker": proof, "failed_unit_policy": "BASELINE"}

    def prepare(self):
        root = self.folder
        before = self.snapshot("stock-a", sha(self.before_file))
        before["apps"] = sorted(before["apps"])
        after = self.snapshot("stock-b", sha(self.before_file), after=True)
        before_path = put(root, "stock-a.json", before)
        after_path = put(root, "stock-b.json", after)
        log = root/"pid.log"
        log.write_text("I/DALI (P10177, T2): eglSwapBuffers finished.\nI/DALI (P10178, T2): eglSwapBuffers finished.\n")
        archive = root/"process.maps"
        archive.write_bytes(b"process map receipt")
        raw = root/"capture.entry"
        raw.write_bytes(b"mock native entry receipt")
        def process(scene, i, app):
            return {"app_id": app, "pid": 10177+i, "start_ticks": i+10, "boot_id": "instrumented",
                    "normal_exit": True, "providers": [NAME], "maps": descriptor(archive), "entry": descriptor(raw)}
        capture = {"route": "entry", "boot_id": "instrumented", "launch_app_ids": list(APPS),
                   "workload_app_ids": list(APPS), "providers": self.base["links"],
                   "scenes": {s:[process(s,i,a) for i,a in enumerate(APPS)] for s in ("TRAIN","HELD_OUT")}}
        train = put(root, "training-capture.json", {"stock": descriptor(before_path), "restoration": descriptor(after_path),
                         "route": "entry", "capture": capture})
        self.site["device_capture_receipts"]["entry"] = str(train)
        candidate = put(root, "candidate.json", self.snapshot("candidate", sha(self.release_file)))
        readiness = put(root, "readiness.json", read(candidate))
        held = put(root, "held-out.json", {"scene": "HELD_OUT", "boot_id": "candidate",
                   "workload_sha256": digest(self.profile["workloads"]["HELD_OUT"]), "stdout_sha256": self.golden,
                   "launches": [{"app_id": app, "pid": 10177+i, "boot_id": "candidate", "normal_exit": True, "exit_observed": True,
                                 "render_log": descriptor(log)} for i,app in enumerate(reversed(APPS))]})
        display = put(root, "display.json", {"boot_id":"candidate","port":"HDMI-A-1","mode":"1920x1080",
                      "active":True,"timing":"60 148500 1920 1080","mode_source":"DRM atomic state","status":"PASS",
                      "connectors":{"HDMI-A-1":{"status":"connected","enabled":"enabled"}},
                      "cma_kib":{"CmaFree":8,"CmaTotal":10}})
        remount = put(root, "remount.json", {"boot_id":"candidate","status":"PASS","records":[]})
        receipt = put(root, "deployment.json", {
            "schema": SCHEMA, "route": "entry", "stock_before": descriptor(before_path), "stock_after": descriptor(after_path),
            "candidate": descriptor(candidate), "readiness": descriptor(readiness), "held_out": descriptor(held), "display": descriptor(display),
            "remount": descriptor(remount), "targets": {NAME: {"path": INSTALLED, "sha256": sha(self.release_file),
            "build_id": self.mark}}, "rpm_sha256": {name:ref["sha256"] for name,ref in self.rel["rpms"].items()}})
        self.site["device_release_receipts"]["entry"] = descriptor(receipt)
        return receipt


class DeviceReleaseTests(unittest.TestCase):
    def test_b04_mock_sdb_collect_to_report_signs_after_strict_evidence(self):
        with TemporaryDirectory() as tmp, ExitStack() as stack:
            p = Path(tmp)
            f = ReleaseFixture(p)
            receipt = f.prepare()
            def fake_link_generation(lane, *_):
                (lane/"generation").mkdir()
                (lane/"generation/release.order").write_bytes(f.order.read_bytes())

            for mock, value in (("stages.compare_native_closures", 1), ("stages.abi", ()),
                                ("stages.compare_segments", None), ("stages.live_sections", {}),
                                ("stages.layout_ranks", (["render"], {})), ("stages.Inputs", f.inputs),
                                ("stages.compare_arm", {"status": "PASS"}), ("stages.layout", {"placed_ranks": 1}),
                                ("stages.verify_generation", None), ("stages.dependency_lock", {}),
                                ("stages.validate_placement", {"status": "PASS"}), ("stages.page_stats", [{"target": NAME, "scene": scene, "status": "MEASURED"}
                                                     for scene in ("TRAIN", "HELD_OUT")]),
                                ("stages.target_manifest", f.target), ("core.Inputs", f.inputs),
                                ("core.verify_generation", None), ("dependencies.dependency_lock", {}),
                                ("build.build_stage", f.rel),
                                ("collect.entry_partition", {NAME: descriptor(p/"capture.entry")}),
                                ("signing.Inputs", f.inputs),
                                ("signing.dependency_lock", {}),
                                ("signing.verify_generation", ({"outputs": {"release.order": sha(f.order)}}, "verified"))):
                stack.enter_context(patch(mock, return_value=value))
            stack.enter_context(patch("stages.make_generation", side_effect=fake_link_generation))
            stack.enter_context(patch.dict(os.environ, {"ORDERFILE_READELF": "/usr/bin/readelf"}))
            (p/"generation").mkdir()
            write(p/"generation/exclusions.json", {"excluded": []})
            training = {**f.base, "stage": "entry", "status": "PASS"}
            training_path = put(p, "training.json", training)
            history = {"baseline": (f.base, None), "train": (training, training_path)}
            collected = stage_action("collect", f.profile, f.site, "entry", p, history)
            self.assertEqual(collected["status"], "PASS")
            self.assertEqual(collected["TRAIN"]["coverage"], {NAME: len(APPS)})
            history["collect"] = collected, None
            generation, release = p/"generate", p/"release"
            generation.mkdir()
            release.mkdir()
            generated = stage_action("generate", f.profile, f.site, "entry", generation, history)
            self.assertEqual(generated["status"], "PASS")
            history["generate"] = generated, None
            with patch("cli.subprocess.check_output", return_value="source\n"):
                released = stage_action("release", f.profile, f.site, "entry", release, history)
            self.assertEqual(released["status"], "PASS")
            history["release"] = released, None
            validated = stage_action("validate", f.profile, f.site, "entry", p, history)
            self.assertEqual(validated["device_oracle"]["status"], "PASS")
            val = put(p, "validated.json", validated)
            history["validate"] = validated,val
            report = stage_action("report", f.profile, f.site, "entry", p, history)
            self.assertEqual(report["status"], "PASS")
            plan = {k: descriptor(put(p, k+".json", v)) for k,v in
                    (("profile",f.profile),("site",f.site),("baseline",f.base),("generated",generated),
                     ("release",released),("report",report))}
            plan["validation"] = descriptor(val)
            plan.update(route="entry", training=descriptor(training_path),
                        collected=descriptor(put(p, "collected.json", collected)))
            sign_plan = put(p,"sign-plan.json",plan)
            sign(sign_plan, p/"signed")
            self.assertEqual((p/"signed"/(NAME+".order")).read_bytes(),f.order.read_bytes())
            catalogue = p/"catalogue"
            catalogue.mkdir()
            (catalogue/"SHA256SUMS").touch()
            (catalogue/"SOURCES.tsv").write_text("copy\toriginal\n")
            with patch("catalog.publish", side_effect=OSError("first directory exchange failed")):
                with self.assertRaisesRegex(OSError, "first directory exchange"):
                    sign(sign_plan, catalogue, namespace="DALi/G")
            self.assertEqual(sorted(path.name for path in catalogue.iterdir()), ["SHA256SUMS", "SOURCES.tsv"])
            sign(sign_plan, catalogue, namespace="DALi/G")
            self.assertEqual((catalogue/"DALi/G"/(NAME+".order")).read_bytes(), f.order.read_bytes())
            self.assertEqual(read(catalogue/"DALi/G/SIGNING.json")["status"], "PASS")
            sign(sign_plan, catalogue, namespace="DALi/G")
            unobserved = {**report, "pages": [{**report["pages"][0], "status": "UNOBSERVED"}, report["pages"][1]]}
            bad_pages_plan = {**plan, "report": descriptor(put(p, "unobserved-report.json", unobserved))}
            with self.assertRaisesRegex(ValueError, "UNOBSERVED"):
                sign(put(p, "unobserved-plan.json", bad_pages_plan), p/"unobserved")
            other_release = put(p, "other-release.json", {**released, "config_sha256": "different candidate"})
            wrong_plan = {**plan, "release": descriptor(other_release)}
            with self.assertRaisesRegex(ValueError, "receipts do not bind|different set of inputs"):
                sign(put(p, "wrong-release-plan.json", wrong_plan), p/"wrongly-signed")
            self.assertGreater(f.sdk.read.call_count, 0)
            document = read(receipt)
            held = read(Path(document["held_out"]["path"]))
            held["scene"] = "TRAIN"
            document["held_out"] = descriptor(put(p, "incorrect-scene.json", held))
            with self.assertRaisesRegex(ValueError, "HELD_OUT differs"):
                verify_device_release(f.profile, f.site, f.base, f.rel, put(p, "bad.json", document))

    def test_b04_no_candidate_receipt_means_no_release_pass(self):
        with TemporaryDirectory() as tmp:
            f = ReleaseFixture(Path(tmp))
            good = f.prepare()
            invalid = read(good)
            del invalid["held_out"]
            with self.assertRaisesRegex(ValueError, "HELD_OUT"):
                verify_device_release(f.profile, f.site, f.base, f.rel, put(f.folder, "partial.json", invalid))


if __name__ == "__main__":
    unittest.main()
