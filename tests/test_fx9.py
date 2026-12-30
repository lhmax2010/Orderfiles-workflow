"""Strict receipt regressions and the approved GNU debuglink exception."""

from copy import deepcopy
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from build_id_gate import (INJECTED, NAMING_DEBUGLINK_ONLY, OPTION, check_naming_a,
                           check_stage_injection, debuglink_crc_field)
from measurement_gate import verify_in_boot
from physical import run_in_boot
from privilege_boot import APPROVED, BOOT_RACE, COMMAND_SHA256, DB_FILES, PRIVILEGE_CHECKER
from provenance import descriptor, read, sha, write
from test_device_v12 import locks_for, mock_in_boot, service_restart_fixture
from test_fx8 import strict_fixture
from verify_device_receipts import verify


class DebuglinkAdmission(unittest.TestCase):
    def fixture(self, folder):
        old_debug, new_debug = (folder/name for name in ("old-debug", "new-debug"))
        for path in (old_debug, new_debug):
            path.mkdir()
        plain, named = folder/"plain", folder/"named"
        for elf, value in ((plain, 1), (named, 2)):
            subprocess.run(["cc", "-g", "-shared", "-fPIC", "-Wl,--build-id=none",
                            "-x", "c", "-o", elf, "-"], input=f"int fixture_{value}(void) {{ return {value}; }}",
                           check=True, text=True)
        for elf, debug in ((plain, old_debug), (named, new_debug)):
            subprocess.run(["objcopy", "--only-keep-debug", elf, debug/"fixture.debug"], check=True)

        stock, ordinary = folder/"stock.so", folder/"packaged.so"
        for output, debug in ((stock, old_debug), (ordinary, new_debug)):
            subprocess.run(["objcopy", "--strip-debug", "--add-gnu-debuglink="+str(debug/"fixture.debug"),
                            plain, output], check=True)
        report = {}
        for phase, elf in (("unnamed", plain), ("named", named)):
            side = {}
            for key in ("elf", "map", "closure"):
                path = folder/(phase + "-" + key)
                path.write_bytes(elf.read_bytes() if key == "elf" else key.encode())
                side[key] = descriptor(path)
            replay = folder/(phase + "-replay.json")
            write(replay, {"status": "PASS", "removed": OPTION, "ordinary_sha256": sha(elf),
                           "baseline_sha256": side["elf"]["sha256"], "closure": side["closure"],
                           "with_build_id": {"status": "PASS", "elf": side["elf"]},
                           "without_build_id": {"status": "PASS", "elf": descriptor(elf)}})
            report[phase] = {"side": side, "ordinary": descriptor(elf), "relink": descriptor(replay),
                             "ordinary_packaged": descriptor(stock if phase == "unnamed" else ordinary)}
        naming = folder/"naming.json"
        write(naming, {"native": {"fixture.so": {"before": report["unnamed"]["side"],
                                                  "after": report["named"]["side"]}}})
        allowed = descriptor(naming)
        report.update(naming=allowed)
        report["named"]["debug_file"] = descriptor(new_debug/"fixture.debug")
        path = folder/"debuglink.json"
        write(path, report)
        return stock, named, ordinary, path, naming, old_debug/"fixture.debug"

    def test_named_debuglink_requires_each_condition(self):
        cases = {"valid": None, "unnamed a": "unnamed ordinary packaged ELF differs",
                 "naming approval": "unadmitted naming deviation", "naming endpoints": "naming proof before differs",
                 "section layout": "section layout", "filename": "debuglink filename differs",
                 "outside CRC": "differ outside", "debug CRC": "CRC differs", "missing debug": "SHA256 mismatch"}
        for label, reason in cases.items():
            with self.subTest(label=label), TemporaryDirectory() as temp:
                folder = Path(temp)
                stock, named, ordinary, plan, naming, wrong_debug = self.fixture(folder)
                data = read(plan)
                if label == "unnamed a":
                    data["unnamed"]["ordinary_packaged"] = descriptor(named)
                if label == "naming endpoints":
                    proof = read(naming)
                    proof["native"]["fixture.so"]["before"]["map"] = descriptor(named)
                    write(naming, proof)
                    data["naming"] = descriptor(naming)
                if label == "section layout":
                    altered = folder/"altered"
                    subprocess.run(["objcopy", "--add-section", ".extra="+str(named),
                                    ordinary, altered], check=True)
                    ordinary = altered
                if label in ("filename", "outside CRC"):
                    _, filename, offset, _ = debuglink_crc_field(ordinary)
                    raw = bytearray(ordinary.read_bytes())
                    field = offset - ((len(filename) + 4) & ~3) if label == "filename" else 0
                    if label == "outside CRC":
                        from identity import ELF
                        image = ELF(ordinary)
                        field, = (sec.offset for sec in image.sections if sec.name == ".text")
                        image.data.close()
                    raw[field] ^= 0x01
                    ordinary.write_bytes(raw)
                if label == "debug CRC":
                    data["named"]["debug_file"] = descriptor(wrong_debug)
                if label == "missing debug":
                    data["named"]["debug_file"]["path"] = str(folder/"missing")
                data["named"]["ordinary_packaged"] = descriptor(ordinary)
                write(plan, data)
                # The real naming binder and captured RPM member gate are exercised with P4.
                # Here their results isolate each step of the byte-level admission.
                with (patch("naming_binding.verify_binding", return_value=naming) as binding,
                      patch("build_id_gate.verify_debug_package", return_value={}) as debug_rpm):
                    if label == "naming approval":
                        binding.side_effect = ValueError("unadmitted naming deviation")
                    result = check_naming_a(folder, "fixture.so", stock, named, ordinary, descriptor(plan))
                self.assertEqual(result["type"], NAMING_DEBUGLINK_ONLY)
                self.assertEqual(result["status"], "PASS" if label == "valid" else "FAIL", result)
                if reason:
                    self.assertIn(reason, result["reason"])
                else:
                    debug_rpm.assert_called_once()
                    policy = {"status": "PASS", "option": OPTION, "stock_sha256": sha(stock)}
                    baseline = {"build_id_deviation": {"fixture.so": {
                        "a": result, "b": {"status": "PASS"}, "c": {"status": "PASS"}, "baseline_policy": policy}},
                        "links": {"fixture.so": {"side": data["named"]["side"]}}}
                    candidate = {"links": {"fixture.so": {"deviations": [INJECTED], "build_id_injection": policy}}}
                    check_stage_injection(baseline, candidate)
                    baseline["links"]["fixture.so"]["side"]["map"] = descriptor(named)
                    with self.assertRaisesRegex(ValueError, "Baseline inputs differ"):
                        check_stage_injection(baseline, candidate)


class OfflineParity(unittest.TestCase):
    def test_strict_candidate_rejects_each_remaining_input_gap(self):
        from device_hooks import SHADER
        from device_sdb import DeviceTargetError

        def unapproved_archive(path):
            with tarfile.open(path, "a") as stream:
                stream.addfile(tarfile.TarInfo("out-of-scope"))

        def invalid_boot_race(candidate, wrong):
            units = [PRIVILEGE_CHECKER]
            pins = dict.fromkeys(DB_FILES, "1"*64)
            checks = {name: {"exit": 0, "argv": argv} for name, argv in APPROVED.items()}
            proof = candidate["privilege_checker"]
            candidate.update(failed_units=units)
            proof.update(failed_units=units, status=BOOT_RACE, commands_sha256=COMMAND_SHA256,
                         checks=checks, pinned_sha256=pins, observed_sha256=pins.copy())
            if wrong == "commands":
                proof["commands_sha256"] = "f"*64
            elif wrong == "database":
                proof["observed_sha256"][DB_FILES[0]] = "f"*64

        for wrong in ("commands", "database"):
            with self.subTest(wrong=wrong), TemporaryDirectory() as temp:
                with self.assertRaisesRegex(DeviceTargetError, "privilege-checker boot evidence rejected"):
                    verify(*strict_fixture(Path(temp), {"candidate": lambda x: invalid_boot_race(x, wrong)}))

        cases = (
            ("Entry scene process", "entry", lambda x: x["capture"]["scenes"]["TRAIN"][0].update(normal_exit=False),
             "missing or foreign process"),
            ("generation modes", "profile", lambda x: x["policy"].update(strict_total_limit=False),
             "Generation exclusion modes differ"),
            ("archive member", "warm_archive_file", unapproved_archive, "out-of-scope hook archive member"),
            ("cohort input receipt", "native", lambda x: x["inputs"].update(release="wrong"),
             "co-deployed Release proof differs"),
            ("report inputs", "report", lambda x: x["inputs"].update(release="wrong"),
             "different set of inputs"),
            ("warm manifest", "warm-hooks", lambda x: x["entries"][SHADER].update(mode=0),
             "stock hook entries changed"),
        )
        for label, role, change, reason in cases:
            with self.subTest(label=label), TemporaryDirectory() as temp:
                with self.assertRaisesRegex(ValueError, reason):
                    verify(*strict_fixture(Path(temp), {role: change}))

    def test_duplicate_key_at_strict_entry(self):
        with TemporaryDirectory() as temp:
            evidence, signed = strict_fixture(Path(temp), {})
            index = evidence/"index.json"
            index.write_bytes(b'{"schema": "foreign", ' + index.read_bytes()[1:])
            with self.assertRaisesRegex(ValueError, "duplicate JSON key: schema"):
                verify(evidence, signed)

    def test_strict_in_boot_checks_preheat_restore_pid_and_miss_inputs(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            lane = root/"run"
            with patch("physical.restart_service", side_effect=service_restart_fixture):
                run_in_boot(mock_in_boot(root), lane, locks_for(root), ("A", "G"), trials=2)
            source = read(lane/"in-boot-evidence.json")
            def duplicate_sample(rows):
                rows[1]["timing"]["pid"] = rows[0]["timing"]["pid"]
                rows[1]["timing"]["observed_pids"] = rows[0]["timing"]["observed_pids"]

            cases = (
                ("prepare", lambda x: x.update(manifest={"fake": True}), "prewarm manifest differs"),
                ("stock", lambda x: x["packages"].update(fixture="changed"), "STOCK_RESTORE_MISMATCH"),
                ("uid", lambda x: x.update(uid=0), "incomplete stock verification"),
                ("timing", lambda x: x[0]["timing"].update(observed_pids=[999]), "application PID changed"),
                ("unique", duplicate_sample, "duplicate sample identity"),
                ("plan", lambda x: x.pop("cold_service"), "plan lacks an approved cold restart service"),
                ("window", lambda x: x[0]["timing"].update(
                    sample_ns=x[0]["timing"]["first_frame_ns"]+6_000_000_000), "PSS snapshot"),
            )
            for label, change, reason in cases:
                with self.subTest(label=label), TemporaryDirectory() as tmp:
                    out = Path(tmp)
                    index = deepcopy(source)
                    roles = {"prepare": (index, "preparation"), "stock": (index, "stock_after"),
                             "uid": (index, "admission"),
                             "timing": (index["arms"][0], "trials"), "window": (index["arms"][0], "trials"),
                             "unique": (index["arms"][0], "trials"), "plan": (index["arms"][0], "plan")}
                    target, key = roles[label]
                    value = read(Path(target[key]["path"]))
                    change(value)
                    path = out/"changed.json"
                    write(path, value)
                    target[key] = descriptor(path)
                    write(out/"in-boot-evidence.json", index)
                    with self.assertRaisesRegex(ValueError, reason):
                        verify_in_boot(out)
            for reason, delay, slots, failure in (
                    ("PSS_WINDOW", 5100, 1, "unapproved measurement"),
                    ("PSS_WINDOW", 6000, 3, "miss budget exceeded")):
                with self.subTest(delay=delay), TemporaryDirectory() as tmp:
                    out = Path(tmp)
                    index = deepcopy(source)
                    record = index["arms"][0]
                    trials = read(Path(record["trials"]["path"]))
                    for row in trials[:slots]:
                        row["refill"] = True
                    missed = [{**{k: row[k] for k in ("arm", "boot_id", "cache", "slot")},
                               "refill": False, "reason": reason, "delay_ms": delay} for row in trials[:slots]]
                    path = out/"trials.json"
                    write(path, trials)
                    record["trials"] = descriptor(path)
                    path = out/"misses.json"
                    write(path, missed)
                    index["missed"] = descriptor(path)
                    write(out/"in-boot-evidence.json", index)
                    with self.assertRaisesRegex(ValueError, failure):
                        verify_in_boot(out)
