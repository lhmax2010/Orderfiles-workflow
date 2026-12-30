"""Exercise shared gates after resealing synthetic strict exports."""

from copy import deepcopy
from io import BytesIO
from pathlib import Path
import re
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from boot_gate import RETRY_CHECKS
from device_hooks import HOOKS, SHADER, archive_receipt
from measurement_gate import verify_in_boot, verify_misses
from physical import check_measurement_rpm_replacement, run_in_boot
from provenance import descriptor, digest, parse_json, read, sha, write
from stages import device_validation_inputs, order_contract
from test_device_v12 import locks_for, mock_in_boot, service_restart_fixture
from test_fx1_device_release import NAME, ReleaseFixture
from verify_device_receipts import ENTRY_STAGES, STAGES, verify


def strict_fixture(root, override):
    """Seal each synthetic original and all of its downstream references."""
    fixture = ReleaseFixture(root)
    previous = read(fixture.prepare())
    roots = dict(zip(HOOKS, HOOKS))
    cache = SHADER.lstrip("/")
    warm_archive = root/"warm.tar"
    with tarfile.open(warm_archive, "w") as stream:
        directory = tarfile.TarInfo(cache)
        directory.type = tarfile.DIRTYPE
        stream.addfile(directory)
        page = b"shader"
        item = tarfile.TarInfo(cache + "/fixture.shader")
        item.size = len(page)
        stream.addfile(item, BytesIO(page))
    warm_entries = archive_receipt(warm_archive.read_bytes(), roots, [SHADER])
    override.get("warm_archive_file", lambda _: None)(warm_archive)
    warm_hooks = {"roots": roots, "links": {}, "entries": warm_entries}
    stock_hooks = {**warm_hooks, "entries": {SHADER: warm_entries[SHADER]}}

    def save(label, value):
        override.get(label, lambda _: None)(value)
        path = root/(label + ".json")
        write(path, value)
        return descriptor(path)

    def original(name):
        obj = read(Path(previous[name]["path"]))
        if name in ("stock_before", "stock_after", "candidate"):
            installed = previous["targets"][NAME]["path"]
            obj["aliases"] = {installed: installed}
            obj["hooks"] = deepcopy(warm_hooks if name == "candidate" else stock_hooks)
        return obj

    def stock(boot, before):
        obj = original("stock_before" if before else "stock_after")
        obj.update(boot_id=boot, privilege_checker={**obj["privilege_checker"], "boot_id": boot})
        return obj

    admission = save("entry-stock", stock("entry-stock", True))
    restored = save("entry-restored", stock("stock-b", False))
    captured = read(Path(fixture.site["device_capture_receipts"]["entry"]))["capture"]
    rpms = fixture.rel["rpms"]
    inventory = {name: ["/usr/lib/fixture.so\t-rwxr-xr-x\t"] for name in rpms}
    entry_inventory = save("entry-inventory", deepcopy(inventory))
    candidate_inventory = save("candidate-inventory", deepcopy(inventory))
    entry = save("entry", {"route": "entry", "stock": admission, "restoration": restored, "capture": captured,
                           "rpm_inventory": entry_inventory})
    entry_plan = save("entry-plan", {"route": "entry", "targets": {NAME: {"link": captured["providers"][NAME]}},
                                    "stock_rpms": rpms, "training_rpms": rpms})
    training = {"status": "PASS", "stage": "entry"}
    collected = {"status": "PASS", "route": "entry", "training_sha256": digest(training), "device_capture": entry,
                 **{scene: {"device_capture": entry.copy()} for scene in ("TRAIN", "HELD_OUT")}}
    collected_ref = save("collected", collected)
    run = {"route": "entry", "training_sha256": digest(training), "collected_sha256": digest(collected)}
    generation = {"status": "PASS", "device_run": run, "targets": {
        NAME: {"selection": "ORDERED", "order": descriptor(fixture.order), "target": descriptor(fixture.target)}}}
    release = {**fixture.rel, "device_run": run,
               "order_contracts": {NAME: order_contract(fixture.target, fixture.order)}}
    package = fixture.profile["package"]
    refs = {role: save(role, doc) for role, doc in (
        ("profile", fixture.profile), ("site", fixture.site), ("baseline", fixture.base), ("generated", generation),
        ("release", release), ("training", training))}
    refs["collected"] = collected_ref
    refs["native"] = save("native", {"status": "PASS", "targets": {NAME: {}},
                                     "inputs": device_validation_inputs(fixture.profile, fixture.base, generation, release)})
    group = {key: refs[key] for key in ("profile", "site", "baseline", "generated", "release", "native")}
    group_ref = save("group", [group])
    expected = original("display")
    approved = save("approved", {"groups": [refs], "route": "entry", "boot_id": "stock-b",
                                 "capture_sha256": entry["sha256"], "display_baseline": expected,
                                 "stock_rpms": rpms,
                                 "warm_archive": descriptor(warm_archive), "remaining_boot_retries": 1})
    candidate = {role: save(role, original(role)) for role in ("candidate", "readiness", "held_out", "remount", "display")}
    candidate.update(stock_before=restored, stock_after=save("final-stock", stock("final-stock", False)))
    contract = {**previous, **candidate, "approved_plan": approved, "group": group_ref,
                "warm_hooks": save("warm-hooks", warm_hooks), "warm_archive": descriptor(warm_archive),
                "reboot_retries": 0, "retry_records": save("retries", []), "rpm_inventory": candidate_inventory}
    contract_ref = save("contract", contract)
    # Record the inputs an honest signer would expect, even for intentionally inconsistent captures.
    binding = {**device_validation_inputs(fixture.profile, fixture.base, generation, release), **run}
    witness = {"status": "PASS", "receipt": contract_ref, "candidate_boot": "candidate", "stock_after_boot": "final-stock",
               "targets": previous["targets"], "evidence": candidate}
    validation = save("validation", {"status": "PASS", "native_status": "PASS", "inputs": binding,
                                     "device_oracle": witness, "targets": {
                                         NAME: {"selection": "ORDERED", "layout": {"placed_ranks": 1}}}})
    report = save("report", {"status": "PASS", "inputs": binding, "validation": validation,
                             "pages": [{"scene": scene, "target": NAME, "status": "MEASURED"}
                                       for scene in ("TRAIN", "HELD_OUT")]})
    plan = save("sign-plan", {**refs, "route": "entry", "validation": validation, "report": report})
    signing = save("sign-receipt", {**refs, "status": "PASS", "route": "entry", "inputs": binding,
                                    "validation": validation, "report": report, "sha256": {NAME + ".order": sha(fixture.order)}})
    sources = {
        "entry-admission": {"stock": admission},
        "entry-deployment": {"plan": entry_plan, "inventory": entry_inventory},
        "train": {"capture": entry},
        "entry-restoration": {"stock": restored},
        "generate": {package + "/" + k: refs[k] for k in ("training", "collected", "generated", "release")},
        "admission": {"stock": restored},
        "deployment": {"plan": approved, "group": group_ref, "inventory": candidate_inventory,
                       **{"0/" + k: refs[k] for k in ("profile", "baseline", "native", "site")}},
        "boot": {k: candidate[k] for k in ("candidate", "readiness", "display", "remount")},
        "held-out": {"scene": candidate["held_out"]},
        "restoration": {"stock": candidate["stock_after"], "deployment": contract_ref},
        "validate": {package: validation},
        "report": {package: report},
        "signing": {package + "/plan": plan, package + "/receipt": signing},
    }
    evidence, signed = root/"export", root/"signed"
    originals = evidence/"originals"
    originals.mkdir(parents=True)
    signed.mkdir()
    (signed/(NAME + ".order")).write_bytes(fixture.order.read_bytes())
    (signed/"SHA256SUMS").write_text(f"{sha(fixture.order)}  {NAME}.order\n")
    for ref in (*candidate.values(), *refs.values(), *contract.values()):
        if isinstance(ref, dict) and "path" in ref:
            (originals/ref["sha256"]).write_bytes(Path(ref["path"]).read_bytes())
    for ref in (descriptor(fixture.target), fixture.rel["rpms"]["example"], fixture.rel["links"][NAME]["packaged_elf"]):
        (originals/ref["sha256"]).write_bytes(Path(ref["path"]).read_bytes())
    rows, prior = [], None
    for stage in ENTRY_STAGES + STAGES:
        bundle = {}
        for key, ref in sources[stage].items():
            raw = Path(ref["path"]).read_bytes()
            (originals/ref["sha256"]).write_bytes(raw)
            bundle[key] = parse_json(raw)
        path = evidence/(stage + ".json")
        write(path, bundle)
        rows.append({"stage": stage, "input_sha256": prior, "output_sha256": sha(path),
                     "original_receipts_sha256": {k: r["sha256"] for k, r in sources[stage].items()}})
        prior = sha(path)
        if stage == "held-out":
            logs = [row["render_log"] for row in bundle["scene"]["launches"]]
            rows[-1]["render_logs"] = {ref["path"]: ref["sha256"] for ref in logs}
            for ref in logs:
                (originals/ref["sha256"]).write_bytes(Path(ref["path"]).read_bytes())
    write(evidence/"index.json", {"schema": "orderfile-device-receipt-export-v2", "stages": rows,
                                 "signed_sha256sums": sha(signed/"SHA256SUMS")})
    return evidence, signed


class Fx8(unittest.TestCase):
    def test_candidate_gates_after_resealing(self):
        cases = (
            ("route", "collected", lambda x: x.update(route="temporal"), "do not bind"),
            ("scene reference", "collected", lambda x: x["TRAIN"].update(device_capture={}), "candidate capture differs"),
            ("boot", "approved", lambda x: x.update(boot_id="other"), "capture stock restoration"),
            ("schema", "contract", lambda x: x.update(schema="other"), "unknown device Release"),
            ("identity", "candidate", lambda x: x.update(image="other"), "candidate differs in image"),
            ("uid", "candidate", lambda x: x.update(uid=0), "incomplete candidate or stock device state"),
            ("mount", "candidate", lambda x: x.update(root_mount_line="disk / ext4 ro,nosuid 0 0"), "mount"),
            ("failed units", "readiness", lambda x: x.update(failed_units=["fixture.service"]), "failed units differ"),
            ("package", "candidate", lambda x: x["packages"].update(example="different"), "candidate differs in packages"),
            ("stock", "final-stock", lambda x: x["rpm_verify"].update(example={"rc": 1}), "MISMATCH"),
            ("hooks", "candidate", lambda x: x["hooks"]["entries"].pop(SHADER + "/fixture.shader"), "prewarmed hooks"),
            ("alias", "contract", lambda x: x.update(aliases={}), "candidate or restored installed aliases differ"),
            ("payload", "candidate", lambda x: x["elf"][next(iter(x["elf"]))].__setitem__(0, "f"*64), "installed hash or SMACK"),
            ("RPM scope", "contract", lambda x: x.update(rpm_sha256={}), "deployment RPMs differ"),
            ("group", "approved", lambda x: x.update(groups=[]), "differs from the approved plan"),
            ("native", "native", lambda x: x.update(status="FAIL"), "co-deployed Release proof differs"),
            ("timing", "display", lambda x: x.update(timing="other"), "Display timings differ"),
            ("display status", "display", lambda x: x.update(status="FAIL"), "display receipt is not PASS"),
            ("CMA", "display", lambda x: x["cma_kib"].update(CmaFree=100), "CMA proof differs"),
            ("remount", "remount", lambda x: x.update(status="FAIL"), "unattributed remount"),
            ("HELD_OUT", "held_out", lambda x: x["launches"].reverse(), "application sequence differs"),
            ("exit", "held_out", lambda x: x["launches"][0].update(normal_exit=False), "render and exit not proved"),
            ("ranks", "validation", lambda x: x["targets"][NAME]["layout"].update(placed_ranks=0), "native placement"),
            ("pages", "report", lambda x: x.update(pages=[]), "page observations"),
            ("retry limit", "contract", lambda x: x.update(reboot_retries=2), "retry budget exceeded"),
            ("retry witness", "contract", lambda x: x.update(reboot_retries=1), "retry evidence differs"),
            ("warm archive approval", "approved", lambda x: x["warm_archive"].update(sha256="a"*64),
             "warm archive differs from the approved plan"),
            ("Release mode", "release", lambda x: x["order_contracts"][NAME]["modes"].update(strict_total_limit=False),
             "Release order contract differs"),
        )
        with TemporaryDirectory() as directory:
            self.assertEqual(verify(*strict_fixture(Path(directory), {})), 1)
        for name, doc, change, reason in cases:
            with self.subTest(gate=name), TemporaryDirectory() as directory:
                evidence, signed = strict_fixture(Path(directory), {doc: change})
                with self.assertRaisesRegex(ValueError, reason):
                    verify(evidence, signed)

    def test_candidate_retry_arm_after_resealing(self):
        for arm in ("A", "G"):
            with self.subTest(arm=arm), TemporaryDirectory() as directory:
                def record(value):
                    value.append({"arm": arm, "reboot_attempted": True, "result": "RETRY_PASS",
                                  "checks": dict.fromkeys(RETRY_CHECKS, True)})
                evidence, signed = strict_fixture(Path(directory), {
                    "retries": record, "contract": lambda x: x.update(reboot_retries=1)})
                if arm == "G":
                    self.assertEqual(verify(evidence, signed), 1)
                else:
                    with self.assertRaisesRegex(ValueError, "retry evidence differs"):
                        verify(evidence, signed)

    def test_measurement_miss_reason_and_window(self):
        slot = ("G", "fixture-boot", "cold", 1)
        row = dict(zip(("arm", "boot_id", "cache", "slot"), slot), refill=False)
        verify_misses([{**row, "reason": "PSS_WINDOW", "delay_ms": 6000}], {slot})
        for reason, delay in (("PACKAGE_INSTALL_FAILED", 6000), ("PSS_WINDOW", 5000),
                              ("FIRST_FRAME_TIMEOUT", 6000)):
            with self.subTest(reason=reason, delay=delay), self.assertRaisesRegex(ValueError, "unapproved measurement"):
                verify_misses([{**row, "reason": reason, "delay_ms": delay}], {slot})

    def test_install_and_restore_require_matching_ownership(self):
        with TemporaryDirectory() as directory:
            path = Path(directory)
            adapter = Mock()
            row = ["/usr/lib/fixture.so\t-rwxr-xr-x\t"]
            good = dict.fromkeys(("stock", "replacement", "installed"), row)
            adapter.rpm_file_inventory.return_value = {"fixture": good}
            expected = {"fixture": "a"*64}
            check_measurement_rpm_replacement(adapter, "G", path, expected)
            adapter.rpm_file_inventory.return_value = {"fixture": {**good, "installed": ["different"]}}
            for arm in ("G", "stock"):
                with self.subTest(arm=arm), self.assertRaisesRegex(ValueError, "file inventories differ"):
                    check_measurement_rpm_replacement(adapter, arm, path, expected)

    def test_in_boot_reuses_measurement_gates(self):
        cases = (
            ("installation", "rpm_sha256", lambda row: row.update(fixture="bad"), "installed RPMs"),
            ("boot", "boot_id", lambda _: "stock-before", "boot ID reused"),
            ("trials", "cold_service", lambda row: row[0]["service_restart"].update(unit="wrong.service"), "approved service"),
            ("trials", "metrics", lambda row: row[0].update(system_pss_kib=-1), "invalid system_pss"),
            ("hook_observation", "boot_id", lambda _: "foreign", "hook verification belongs"),
        )
        with TemporaryDirectory() as directory:
            root = Path(directory)
            lane = root/"measurement"
            with patch("physical.restart_service", side_effect=service_restart_fixture):
                run_in_boot(mock_in_boot(root), lane, locks_for(root), ("A", "G"), trials=1)
            self.assertEqual(verify_in_boot(lane), 4)
            original = read(lane/"in-boot-evidence.json")
            for role in ("rpm_replacement", "stock_rpm_replacement"):
                for fault in ("missing", "wrong owner"):
                    with self.subTest(role=role, fault=fault), TemporaryDirectory() as temp:
                        folder = Path(temp)
                        index = deepcopy(original)
                        source = index if role.startswith("stock") else index["arms"][0]
                        if fault == "missing":
                            del source[role]
                        else:
                            doc = read(Path(source[role]["path"]))
                            next(iter(doc.values()))["installed"] = ["invalid"]
                            out = folder/"inventory.json"
                            write(out, doc)
                            source[role] = descriptor(out)
                        write(folder/"in-boot-evidence.json", index)
                        with self.assertRaisesRegex(ValueError, "missing .*RPM replacement|file inventories differ"):
                            verify_in_boot(folder)
            for i, (role, field, mutate, reason) in enumerate(cases):
                with self.subTest(role=role, field=field), TemporaryDirectory() as temp:
                    folder = Path(temp)
                    index = deepcopy(original)
                    record = index["arms"][0]
                    value = read(Path(record[role]["path"]))
                    if role == "trials":
                        mutate(value)
                    elif field == "rpm_sha256":
                        mutate(value[field])
                    else:
                        value[field] = mutate(value[field])
                    out = folder/f"changed-{i}.json"
                    write(out, value)
                    record[role] = descriptor(out)
                    write(folder/"in-boot-evidence.json", index)
                    with self.assertRaisesRegex(ValueError, reason):
                        verify_in_boot(folder)

    def test_previews_put_both_checks_before_each_replacement(self):
        script = Path(__file__).resolve().parents[1]/"examples/v12/dv2-pilot.sh"
        for pilot in ("dali", "gstreamer"):
            with self.subTest(pilot=pilot):
                preview = subprocess.check_output(["sh", script, pilot, "--print-only"], text=True)
                lines = preview.splitlines()
                replacements = [i for i, line in enumerate(lines) if "rpm -U" in line and "--replacefiles" in line]
                self.assertEqual(len(replacements), 4 if pilot == "dali" else 2)
                for i in replacements:
                    self.assertRegex(lines[i-1], r"VERIFY_.*STAGED_SHA256_AND_PER_FILE_RPM_OWNERSHIP")
                if pilot == "dali":
                    dirs = re.findall(r"(<[A-Z_]+>)/training-<PACKAGE>\.rpm", preview)
                    self.assertEqual(dirs, ["<ENTRY_STAGING>", "<RELEASE_STAGING>"])
