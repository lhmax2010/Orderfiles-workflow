"""Test failures at the receipt consumption boundaries."""
from copy import deepcopy
from pathlib import Path
import os
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
import zipfile

from build_id_gate import captured_runtime_paths
from catalog import publish_orders
from device_sdb import DeviceTargetError
from measurement_gate import verify_in_boot
from naming_binding import requires_proof, verify_binding
from physical import run_in_boot
from privilege_boot import APPROVED, BOOT_RACE, COMMAND_SHA256, DB_FILES, admitted
from provenance import descriptor, read, sha, write
from recovery import recover, run_guarded
from release_v12 import payload, scan
from test_device_v12 import locks_for, mock_in_boot, mock_measurement, service_restart_fixture
from unique_linkage import compare
from workload import compiler_command


class ReceiptBindings(unittest.TestCase):
    def test_r_b1_partial_naming_proof_and_false_rename_inventory_are_rejected(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            obj = root/"main.o"
            elf = root/"lib.so"
            mapping = root/"lib.map"
            archive = root/"capture.tar"
            name = "lib.so"
            logical = str(obj)
            sides, records = {}, {}
            for phase, asm in (("before", "local"), ("after", "local.__uniq.42")):
                code = ('static int f(int n) __asm__("' + asm + '");\n'
                        "static int f(int n) {return n + 9;}\nint api(int n) {return f(n);}")
                subprocess.run(["cc", "-c", "-fPIC", "-ffunction-sections", "-x", "c", "-o", obj, "-"],
                               input=code, text=True, check=True)
                subprocess.run([os.environ["K1_HOST_LLD"], "-shared", "--build-id=sha1", "-Map=" + mapping.name,
                                "--reproduce=" + str(archive), "-o", elf.name, obj], cwd=root, check=True)
                frozen = {key: root/(phase + "-" + path.name) for key, path in
                          (("elf", elf), ("map", mapping), ("closure", archive), ("object", obj))}
                for key, path in (("elf", elf), ("map", mapping), ("closure", archive), ("object", obj)):
                    frozen[key].write_bytes(path.read_bytes())
                sides[phase] = {key: descriptor(frozen[key]) for key in ("elf", "map", "closure")}
                records[phase] = frozen["object"]
                sides[phase]["inputs"] = {logical: {"map_label": logical, "sha256": sha(records[phase])}}
            after = {**sides["after"], "objects": [{"map_label": logical, "object": descriptor(records["after"])}]}
            self.assertTrue(requires_proof(root, after))
            proof = root/"naming.json"
            contents = {"status": "PASS", "deviation": "UNIQUE_INTERNAL_LINKAGE_NAMES", "targets": [name],
                        "native": {name: {"after": sides["after"]}}, "objects": []}
            write(proof, contents)
            with self.assertRaisesRegex(ValueError, "both native sides"):
                verify_binding(root, descriptor(proof), name, after)
            contents["native"][name].update(before=sides["before"], closure_changes=[logical])
            contents["changed_objects"] = [logical]
            item = {"tu": logical, **{key: descriptor(path) for key, path in records.items()},
                    **compare(records["before"], records["after"])}
            contents["objects"] = [item]
            write(proof, contents)
            verify_binding(root, descriptor(proof), name, after)
            item["renamed"]["local"] = "local.__uniq.19"
            write(proof, contents)
            with self.assertRaisesRegex(ValueError, "actual symbols"):
                verify_binding(root, descriptor(proof), name, after)

    def test_r_b3_empty_restoration_keeps_held(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, run = root/"state.json", root/"run"
            locks = locks_for(root)
            def fails(bind):
                run.mkdir()
                write(run/"restoration.json", {})
                raise ValueError("failed after changing packages")
            with self.assertRaisesRegex(ValueError, "changing packages"):
                run_guarded(state, locks, "fixture-board", "train", run, None, fails)
            result = read(state)
            self.assertEqual(result["status"], "HELD")
            self.assertIn("changing packages", result["message"])
            adapter_factory = Mock()
            with self.assertRaisesRegex(ValueError, "no sealed"):
                recover(adapter_factory, state, locks, "fixture-board", root/"attempt")
            adapter_factory.assert_not_called()

    def test_r_b3_reject_changed_derived_plan_and_old_terminal_boot(self):
        for tampered in (True, False):
            with self.subTest(tampered=tampered), TemporaryDirectory() as tmp:
                root = Path(tmp)
                adapter = mock_measurement(root)
                state, run, original = root/"state.json", root/"run", root/"plan.json"
                rpm = root/"fixture.rpm"
                rpm.write_bytes(b"fixture")
                plan = {"route": "entry", "stock_rpms": {"fixture": descriptor(rpm)},
                        "training_rpms": {"fixture": descriptor(rpm)}, "release_recovery": True}
                write(original, plan)
                locks = locks_for(root)
                def fails(bind):
                    run.mkdir()
                    stock = adapter.admit(run)
                    prepared = adapter.prepare(run)
                    backup = run/"backup.json"
                    write(backup, {"hooks": prepared["stock_archive"]})
                    inventory = run/"inventory.json"
                    write(inventory, {"fixture": ["/usr/lib/fixture.so\t-rwxr-xr-x\t"]})
                    derived = run/"derived.json"
                    write(derived, plan)
                    bind(stock=Path(stock["path"]), backup=backup, inventory=inventory, rollback=derived)
                    raise ValueError("partial install")
                with self.assertRaisesRegex(ValueError, "partial install"):
                    run_guarded(state, locks, "fixture-board", "deploy-device-release", run, original, fails, derived=plan)
                factory = Mock(return_value=adapter)
                if tampered:
                    write(run/"derived.json", {**plan, "route": "temporal"})
                    message = "SHA256 mismatch"
                else:
                    initial = {"serial": "fixture-board", "image": "fixture-image", "boot_id": "modified"}
                    adapter.recovery_identity.return_value = initial
                    adapter.recovery_reboot.return_value = {**initial, "boot_id": "diagnostic"}
                    adapter.recovery_inventory.return_value = {
                        "boot_id": "diagnostic", "packages": {"fixture": "fixture-1.armv7l"}}
                    adapter.recovery_restore.side_effect = lambda plan, backup, run, before, boot, output: adapter.admit(output)
                    message = "STOCK_RESTORE_MISMATCH"
                with self.assertRaisesRegex(ValueError, message):
                    recover(factory, state, locks, "fixture-board", root/"attempt")
                self.assertEqual(read(state)["status"], "HELD")
                self.assertTrue((root/"attempt/recovery-failed.json").is_file())
                self.assertEqual(factory.call_count, int(not tampered))

    def test_r_b4_reject_same_boot_negative_metrics_and_duplicate_samples(self):
        for fault, reason in (("boot", "boot ID reused"), ("metric", "invalid system_pss"),
                              ("duplicate", "duplicate sample identity")):
            with self.subTest(fault=fault), TemporaryDirectory() as tmp:
                root = Path(tmp)
                adapter = mock_in_boot(root, repeated=fault == "boot")
                sample = adapter.sample.side_effect
                if fault == "metric":
                    adapter.sample.side_effect = lambda *args: {**sample(*args), "system_pss_kib": -1}
                if fault == "duplicate":
                    adapter.sample.side_effect = lambda boot, cache, slot, folder, again: sample(boot, "cold", 1, folder, False)
                with patch("physical.restart_service", side_effect=service_restart_fixture), self.assertRaisesRegex(ValueError, reason):
                    run_in_boot(adapter, root/"test", locks_for(root), ("A", "G"), trials=1)
                self.assertFalse((root/"test/in-boot-evidence.json").exists())

    def test_r_b4_sealed_in_boot_evidence_rechecks_samples_offline(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            adapter = mock_in_boot(root)
            with patch("physical.restart_service", side_effect=service_restart_fixture):
                run_in_boot(adapter, root/"test", locks_for(root), ("A", "G"), trials=1)
            self.assertEqual(verify_in_boot(root/"test"), 4)

    def test_r_i1_bool_and_missing_digest_each_rejected(self):
        pins = dict.fromkeys(DB_FILES, "a"*64)
        proof = {"failed_units": ["privilege-checker-integrity.service"], "pinned_sha256": pins,
                 "observed_sha256": pins, "commands_sha256": COMMAND_SHA256,
                 "checks": {key: {"exit": 0, "argv": argv} for key, argv in APPROVED.items()}}
        self.assertEqual(admitted(proof), BOOT_RACE)
        boolean = deepcopy(proof)
        for check in boolean["checks"].values():
            check["exit"] = False
        missing = {key: value for key, value in proof.items() if key != "commands_sha256"}
        for item in (boolean, missing):
            with self.assertRaises(DeviceTargetError):
                admitted(item)

    def test_r_i2_lossy_lld_runpath_is_recovered_only_from_captured_original(self):
        converted, _ = captured_runtime_paths(["--chroot", ".", "--rpath=usr/lib"],
                                              ["--rpath", "/usr/lib"])
        self.assertEqual(converted[-1], "--rpath=/usr/lib")
        with self.assertRaisesRegex(ValueError, "runtime path differs"):
            captured_runtime_paths(["--rpath=usr/lib"], ["--rpath", "/elsewhere"])

    def test_r_i3_unproved_compiler_in_shell_fails_closed(self):
        approved = {"/usr/bin/clang": "a"*64, "cc": "a"*64}
        for script in ("/usr/bin/clang -o workload source.c", "cc source.c", '$CC source.c',
                       "arm-platform-clang-22 source.c", "./compile-wrapper"):
            with self.assertRaisesRegex(ValueError, "shell recipe cannot be proved"):
                compiler_command(approved, ["/bin/sh", "-c", script])
        command, flags = compiler_command(approved, ["/bin/sh", "-ec", "cc t.c $(pkg-config --cflags glib-2.0)"])
        self.assertEqual(command, ["cc", "t.c"])
        self.assertEqual(flags[0], "pkg-config")
        self.assertIsNone(compiler_command(approved, ["/bin/sh", "-ec",
                          "mkdir schemas && cp /of-source/*.xml schemas/ && glib-compile-schemas schemas"]))

    def test_r_i4_existing_group_has_to_verify_release_and_signing(self):
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            root = repo/"catalogue"
            root.mkdir()
            (root/"SHA256SUMS").touch()
            (root/"SOURCES.tsv").write_text("copy\toriginal\n")
            order = repo/"candidate.order"
            order.write_text("known\n")
            proof = {"status": "PASS", "sha256": {"one.so.order": sha(order)},
                     **dict.fromkeys(("release", "validation", "report"), descriptor(order))}
            publish_orders(root, {}, {"one.so": order}, "Demo/G")
            with self.assertRaisesRegex(ValueError, "no comparable SIGNING"):
                publish_orders(root, {}, {"one.so": order}, "Demo/G", receipt=proof)
            write(root/"Demo/G/SIGNING.json", proof)
            self.assertEqual(publish_orders(root, {}, {"one.so": order}, "Demo/G", receipt=proof), 1)
            changed = repo/"changed.json"
            changed.write_text("{}\n")
            with self.assertRaisesRegex(ValueError, "release reference differs"):
                publish_orders(root, {}, {"one.so": order}, "Demo/G",
                               receipt={**proof, "release": descriptor(changed)})

    def test_release_payload_ignores_git_metadata_only_at_root(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/".git").mkdir()
            (root/".git"/"HEAD").write_text("ref: refs/heads/main\n")
            (root/"docs").mkdir()
            (root/"docs"/".git").write_text("not repository metadata\n")
            (root/"README.md").write_text("release\n")
            self.assertEqual(sorted(payload(root)), ["README.md", "docs/.git"])

    def test_i08_marker_found_only_inside_compressed_member(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)/"archive.zip"
            marker = "creden" + "tial=" + "invented8421"
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("nested/content.txt", marker)
            self.assertNotIn(marker.encode(), path.read_bytes())
            self.assertEqual(scan({path.name: path}, set()),
                             [{"file": path.name, "scope": "archive_member",
                               "rule": "credential_assignment", "matches": 1}])
