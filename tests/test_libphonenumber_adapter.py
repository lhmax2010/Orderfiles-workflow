from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools/package-capture"), str(ROOT / "packages/libphonenumber")]
from adapters import adapter_for, staged_role, workloads_for
from intranet import rpm_groups
from provenance import sha, write


class PhoneAdapterTests(unittest.TestCase):
    def test_registered_adapter_keeps_held_out_and_eh_out_of_training(self):
        adapter = adapter_for("libphonenumber")
        self.assertEqual(adapter.PHASE, {"kind": "NONE"})
        self.assertEqual(adapter.SONAME, "libphonenumber.so.7")
        self.assertEqual(len(workloads_for(adapter, None)), 3)
        self.assertEqual(len(workloads_for(adapter, None, evaluation=True)), 6)

    def test_staged_role_missing_receipt_modified_and_extra_files_fail(self):
        adapter = adapter_for("libphonenumber")
        with TemporaryDirectory() as temp:
            inputs = Path(temp)
            lane = inputs / "lane"
            with self.assertRaisesRegex(ValueError, "not been admitted"):
                staged_role(adapter, "baseline", inputs, lane)
            package = inputs / "libphonenumber-packaging" / "baseline"
            package.mkdir(parents=True)
            spec = package / "libphonenumber.spec"
            spec.write_text("synthetic-adapter-test")
            write(inputs / "libphonenumber-admission.json", {"schema": "phone-stage-inputs-v1",
                  "status": "ADMITTED", "roles": {"baseline": {"inventory": {spec.name: sha(spec)}}}})
            spec.write_text("mutated")
            with self.assertRaisesRegex(ValueError, "bytes changed"):
                staged_role(adapter, "baseline", inputs, lane)
            spec.write_text("synthetic-adapter-test")
            (package / "extra").touch()
            with self.assertRaisesRegex(ValueError, "inventory differs"):
                staged_role(adapter, "baseline", inputs, lane)
            (package / "extra").unlink()
            self.assertEqual(staged_role(adapter, "baseline", inputs, lane)[1].read_text(), spec.read_text())

    def test_invalid_observed_dependency_inventory(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "source.txt").write_text("fake-1.0-1.armv7l\nfake-1.0-1.armv7l\n")
            with self.assertRaisesRegex(ValueError, "inventory"):
                rpm_groups(root, root)
            (root / "source.txt").write_text("fake-1.0-1.armv7l\n")
            with self.assertRaisesRegex(ValueError, "missing approved RPM"):
                rpm_groups(root, root)


class FreshPhoneTests(unittest.TestCase):
    def test_holds_preexisting_lock_and_stops_if_busy(self):
        import fcntl
        from fresh_run import admission

        with TemporaryDirectory() as temp:
            root = Path(temp)
            first, second = root / "first.lock", root / "second.lock"
            first.touch()
            with second.open("wb") as competing:
                fcntl.flock(competing, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaisesRegex(ValueError, "shared lock is busy"):
                    with admission((first, second), root):
                        self.fail("resource gate ran with an unavailable lock")
            with first.open("rb") as released:
                fcntl.flock(released, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_missing_rpm_in_fresh_snapshot_fails_before_build(self):
        from fresh_run import freeze_repository

        with TemporaryDirectory() as temp:
            root = Path(temp)
            config = root / "build.conf"
            config.write_text("synthetic")
            with self.assertRaisesRegex(ValueError, "missing from this GBS cache"):
                freeze_repository(root, root / "lane", config, {"fixture.armv7l": "(none):1-1"})

    def test_resume_preserves_baseline_receipt_when_resource_gate_fails(self):
        from contextlib import contextmanager
        from unittest.mock import patch
        from fresh_run import args_for, run
        from provenance import read

        @contextmanager
        def blocked(*_):
            raise ValueError("shared resource admission blocked")
            yield

        with TemporaryDirectory() as temp:
            root = Path(temp)
            original = root / "RESULT.json"
            write(original, {"status": "PASS", "scope": "BASELINE"})
            initial = sha(original)
            args = args_for(["--work", temp, "--resume-baseline"])
            with (patch("fresh_run.admission", blocked),
                  patch("fresh_run.source_role") as build,
                  patch("fresh_run.locate_tools") as tools):
                self.assertEqual(run(args), 1)
            build.assert_not_called()
            tools.assert_not_called()
            self.assertEqual(sha(original), initial)
            self.assertEqual(read(root / "CONTINUATION.json")["stage"], "baseline-resume")

    def test_resume_rejects_checkpoint_sha_mismatch_and_external_path(self):
        from fresh_run import verified_local
        from provenance import descriptor

        with TemporaryDirectory() as temp:
            root = Path(temp)
            owned = root / "baseline"
            owned.mkdir()
            file = owned / "ROLE.json"
            file.write_text("valid")
            receipt = descriptor(file)
            self.assertEqual(verified_local(root, receipt, file), file)
            file.write_text("changed")
            with self.assertRaisesRegex(ValueError, "SHA256 mismatch"):
                verified_local(root, receipt, file)
            with self.assertRaisesRegex(ValueError, "outside its owned location"):
                verified_local(root, descriptor(Path(__file__)))

    def test_snapshot_paths_are_usable_after_publication(self):
        from unittest.mock import patch
        from fresh_run import freeze_repository, frozen_repository

        with TemporaryDirectory() as temp:
            root = Path(temp)
            lane = root / "lane"
            cache = lane / "GBS-ROOT/local/cache/repository"
            cache.mkdir(parents=True)
            rpm = cache / "fixture-1-1.armv7l.rpm"
            rpm.write_bytes(b"small checkpoint fixture")
            config = lane / "build.conf"
            config.write_text("fixture")

            def metadata(argv, **_):
                directory = argv[-1] / "repodata"
                directory.mkdir()
                (directory / "repomd.xml").write_text("fixture")

            with (patch("fresh_run.subprocess.check_output", return_value="fixture.armv7l (none):1-1"),
                  patch("fresh_run.subprocess.run", side_effect=metadata)):
                repo, dist = freeze_repository(root, lane, config, {"fixture.armv7l": "(none):1-1"})
            self.assertNotEqual(rpm.stat().st_ino, (repo / rpm.name).stat().st_ino)
            rpm.write_bytes(b"changed original cache")
            self.assertEqual(frozen_repository(root), (repo, dist))
            self.assertFalse(any(root.glob(".dependencies-*")))

    def test_completed_training_checkpoint_reuses_role_and_rejects_other_baseline(self):
        from unittest.mock import patch
        from fresh_run import training_role
        from provenance import descriptor

        with TemporaryDirectory() as temp:
            work = Path(temp)
            base = work / "baseline"
            base.mkdir()
            baseline = base / "ROLE.json"
            baseline.write_text("admitted baseline")
            lane = work / "entry"
            lane.mkdir()
            source = {}
            for key in ("elf", "map", "closure"):
                file = lane / key
                file.write_text(key)
                source[key] = descriptor(file)
            capture = lane / "capture/CAPTURE.json"
            capture.parent.mkdir()
            capture.write_text("{}")
            training = {"status": "PASS", "tools": {}, "source": source, "capture": descriptor(capture)}
            write(lane / "ROLE.json", training)
            write(lane / "LINK_INPUT_ADMISSION.json", {})
            write(lane / "TRAINING_CHECKPOINT.json", {
                "baseline_sha256": sha(baseline), "mode": "entry",
                "role": descriptor(lane / "ROLE.json"), "link": descriptor(lane / "LINK_INPUT_ADMISSION.json")})
            with patch("fresh_run.source_role") as rebuild:
                self.assertEqual(training_role(work, work, None, "entry", {"tools": {}}), training)
                baseline.write_text("different baseline")
                with self.assertRaisesRegex(ValueError, "does not bind this baseline"):
                    training_role(work, work, None, "entry", {"tools": {}})
                rebuild.assert_not_called()
