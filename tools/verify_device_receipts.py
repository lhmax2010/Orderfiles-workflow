"""Check an exported device receipt chain against a published order group."""
import argparse
from hashlib import sha256
from itertools import pairwise
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "workflow" / name) for name in ("generic", "v1", "v12")]
from collect import check_capture_ref, check_capture_restoration_boot, check_captured_scenes
from device_release import verify_device_release
from profile import load
from provenance import digest, need, read, sha, parse_json

STAGES = ("admission", "deployment", "boot", "held-out", "restoration", "validate", "report", "signing")
ENTRY_STAGES = ("entry-admission", "entry-deployment", "train", "entry-restoration", "generate")
HEX = re.compile(r"[0-9a-f]{64}")


def original_path(evidence, pin):
    need(isinstance(pin, str) and HEX.fullmatch(pin), "invalid original receipt digest")
    path = evidence/"originals"/pin
    need(path.is_file() and not path.is_symlink(), "missing original receipt bytes")
    return path


def original(evidence, pin):
    data = original_path(evidence, pin).read_bytes()
    need(sha256(data).hexdigest() == pin, "original receipt bytes differ from recorded digest")
    return data


def verify(evidence, signed, *, historical_export=False):
    index = read(evidence / "index.json")
    schema = index["schema"]
    need(schema in ("orderfile-device-receipt-export-v1", "orderfile-device-receipt-export-v2"),
         "unsupported receipt export")
    entry = schema.endswith("-v2")
    need(entry != historical_export,
         "strict verification requires a fresh export with original bytes; use the historical option for v1")
    sequence = ENTRY_STAGES + STAGES if entry else STAGES
    rows = index["stages"]
    need(tuple(row["stage"] for row in rows) == sequence and rows[0]["input_sha256"] is None,
         "unexpected receipt stage sequence")
    stages, originals, render_logs = {}, {}, {}
    for row in rows:
        stage = row["stage"]
        path = evidence / (stage + ".json")
        data = path.read_bytes()
        need(sha256(data).hexdigest() == row["output_sha256"], f"{stage}: exported receipt digest differs")
        bundle = parse_json(data)
        raw = row["original_receipts_sha256"]
        need(raw.keys() == bundle.keys() and all(HEX.fullmatch(h) for h in raw.values()),
             f"{stage}: original receipt inventory differs")
        if entry:
            for key, pin in raw.items():
                need(digest(bundle[key]) == digest(parse_json(original(evidence, pin))),
                     f"{stage}: exported receipt differs from original bytes")
            if stage == "held-out":
                render_logs = row["render_logs"]
        stages[stage], originals[stage] = bundle, raw
    for previous, current in pairwise(rows):
        need(previous["output_sha256"] == current["input_sha256"],
             f"{current['stage']}: input digest differs from preceding output")
    if entry:
        verify_entry(stages, originals)
    before = stages["admission"]["stock"]
    after = stages["restoration"]["stock"]
    deploy = stages["deployment"]["plan"]
    boot = stages["boot"]["candidate"]
    held = stages["held-out"]["scene"]
    receipt = stages["restoration"]["deployment"]
    for label, stage, key in (("stock_before", "admission", "stock"), ("candidate", "boot", "candidate"),
                              ("held_out", "held-out", "scene"), ("stock_after", "restoration", "stock"),
                              ("group", "deployment", "group")):
        need(receipt[label]["sha256"] == originals[stage][key], f"device receipt {label} digest differs")
    if entry:
        orders = verify_candidate(evidence, signed, stages, originals, render_logs)
    else:
        orders = verify_historical(stages, originals, before, after, deploy, boot, held, receipt)
    summed = [line.split(maxsplit=1) for line in (signed / "SHA256SUMS").read_text().splitlines()]
    need(len(summed) == len(orders) and {name: digest for digest, name in summed} == orders
         and sha(signed / "SHA256SUMS") == index["signed_sha256sums"]
         and set(orders) == {p.name for p in signed.glob("*.order")}
         and all(Path(name).name == name and sha(signed / name) == digest for name, digest in orders.items()),
         "published order or checksum manifest differs")
    return len(orders)


def verify_historical(stages, originals, before, after, deploy, boot, held, receipt):
    need(deploy["route"] == receipt["route"] and deploy["boot_id"] == before["boot_id"]
         and len({before["boot_id"], boot["boot_id"], after["boot_id"]}) == 3
         and held["boot_id"] == boot["boot_id"] == stages["boot"]["readiness"]["boot_id"],
         "device receipt route or boot identities differ")
    for field in ("elf", "packages", "rpm_verify", "hooks", "root_mount", "uid"):
        need(before[field] == after[field], f"restored stock {field} differs")
    need(all(launch["normal_exit"] and launch["boot_id"] == boot["boot_id"] for launch in held["launches"]),
         "HELD_OUT launch or exit evidence differs")
    orders = {}
    for package, result in stages["validate"].items():
        report = stages["report"][package]
        plan = stages["signing"][package + "/plan"]
        signing = stages["signing"][package + "/receipt"]
        validation = originals["validate"][package]
        report_sha = originals["report"][package]
        need(result["status"] == result["native_status"] == report["status"] == signing["status"] == "PASS"
             and result["device_oracle"]["receipt"]["sha256"] == originals["restoration"]["deployment"]
             and report["validation"]["sha256"] == signing["validation"]["sha256"] ==
             plan["validation"]["sha256"] == validation
             and signing["report"]["sha256"] == plan["report"]["sha256"] == report_sha
             and signing["release"]["sha256"] == plan["release"]["sha256"],
             f"{package}: validate, report or signing reference differs")
        need(not orders.keys() & signing["sha256"].keys(), "overlapping signed groups")
        orders.update(signing["sha256"])
    return orders


def verify_candidate(evidence, signed, stages, originals, render_logs):
    """Run the candidate validator using only the export's pinned originals."""
    contract = stages["restoration"]["deployment"]
    boot_roles = {"readiness", "display", "remount"}
    need(boot_roles <= contract.keys() and boot_roles <= originals["boot"].keys(),
         "strict export lacks the pinned candidate readiness, display or remount original")
    for key in sorted(boot_roles):
        need(contract[key]["sha256"] == originals["boot"][key], f"device receipt {key} digest differs")
    group = stages["deployment"]["group"]
    need(group and len(group) == len(stages["validate"]), "candidate workload group differs")

    def resolve(ref):
        path = original_path(evidence, ref["sha256"])
        need(sha(path) == ref["sha256"], "original candidate artifact differs from recorded digest")
        return path

    receipt = resolve({"sha256": originals["restoration"]["deployment"]})
    packages, orders = set(), {}
    approved = stages["deployment"]["plan"]
    if "approved_plan" in contract:
        need(contract["approved_plan"]["sha256"] == originals["deployment"]["plan"],
             "candidate does not bind the exported approved plan original")
    need("rpm_inventory" in contract and "inventory" in originals["deployment"]
         and contract["rpm_inventory"]["sha256"] == originals["deployment"]["inventory"],
         "candidate does not bind the exported RPM package inventory")
    from signing import publication_orders, signing_inputs
    from stages import check_generation_modes, check_order_contract
    for idx, item in enumerate(group):
        for key in ("profile", "baseline", "site", "native"):
            need(originals["deployment"][f"{idx}/{key}"] == item[key]["sha256"],
                 "candidate profile, site or native evidence differs from deployed group")
        profile = load(resolve(item["profile"]))
        package = profile["package"]
        need(package in stages["validate"] and package not in packages
             and all(item[key]["sha256"] == originals["generate"][f"{package}/{key}"]
                     for key in ("generated", "release")),
             "candidate deployment differs from the signed package cohort")
        packages.add(package)
        site, base, generated, release = (read(resolve(item[key])) for key in ("site", "baseline", "generated", "release"))
        proof = verify_device_release(profile, site, base, release, receipt, resolve=resolve, approved_plan=approved)
        result = stages["validate"][package]
        training, collected = (stages["generate"][f"{package}/{key}"] for key in ("training", "collected"))
        report = stages["report"][package]
        plan = stages["signing"][package + "/plan"]
        signing = stages["signing"][package + "/receipt"]
        route = contract["route"]
        if "approved_plan" in contract:
            signing_site = read(resolve(plan["site"]))
            need({k: v for k, v in signing_site.items() if k != "device_release_receipts"} ==
                 {k: v for k, v in site.items() if k != "device_release_receipts"},
                 "signing site differs from the approved candidate site")
        expected = signing_inputs(profile, base, generated, release, result, report, route, training, collected)
        published, digests = publication_orders(generated, release, result, lambda name, ref: signed/(name + ".order"))
        for name, order in published.items():
            manifest = resolve(generated["targets"][name]["target"])
            check_generation_modes(profile, manifest, site, resolve)
            check_order_contract(release, name, manifest, order)
        val_pin, report_pin = (originals[stage][package] for stage in ("validate", "report"))
        need(plan["route"] == signing["route"] == route and signing["status"] == "PASS"
             and signing["inputs"] == expected and signing["sha256"] == digests
             and report["validation"]["sha256"] == plan["validation"]["sha256"] ==
                 signing["validation"]["sha256"] == val_pin
             and plan["report"]["sha256"] == signing["report"]["sha256"] == report_pin
             and all(plan[key]["sha256"] == item[key]["sha256"] for key in ("profile", "baseline"))
             and all(signing[key]["sha256"] == plan[key]["sha256"] for key in ("training", "collected", "release"))
             and not orders.keys() & digests.keys(), f"{package}: signed publication differs from shared validation")
        orders.update(digests)
        oracle = result["device_oracle"]
        need(oracle["receipt"]["sha256"] == proof["receipt"]["sha256"]
             and all(oracle[key] == proof[key] for key in ("status", "candidate_boot", "stock_after_boot", "targets"))
             and {key: ref["sha256"] for key, ref in oracle["evidence"].items()} ==
                 {key: ref["sha256"] for key, ref in proof["evidence"].items()},
             "candidate validation witness differs from the shared verification")

    launches = stages["held-out"]["scene"]["launches"]
    need(render_logs == {row["render_log"]["path"]: row["render_log"]["sha256"] for row in launches},
         "unexpected candidate render log inventory")
    return orders


def verify_entry(stages, originals):
    from device_sdb import check_rpm_package_scope
    from stages import check_device_run

    admission = stages["entry-admission"]["stock"]
    restored = stages["entry-restoration"]["stock"]
    receipt = stages["train"]["capture"]
    deployment = stages["entry-deployment"]["plan"]
    need("rpm_inventory" in receipt and "inventory" in originals["entry-deployment"]
         and receipt["rpm_inventory"]["sha256"] == originals["entry-deployment"]["inventory"],
         "Entry does not bind the exported RPM package inventory")
    check_rpm_package_scope(deployment["training_rpms"], deployment["stock_rpms"], "Entry plan")
    check_rpm_package_scope(stages["entry-deployment"]["inventory"], deployment["stock_rpms"], "Entry")
    capture = check_captured_scenes(receipt, deployment["route"], admission, restored)
    release_plan = stages["deployment"]["plan"]
    check_capture_restoration_boot(release_plan["boot_id"], restored)
    need(release_plan["capture_sha256"] == originals["train"]["capture"],
         "candidate deployment does not bind the fixed training capture")
    need(restored["boot_id"] == stages["admission"]["stock"]["boot_id"],
         "training boots and subsequent candidate admission differ")
    need(receipt["stock"]["sha256"] == originals["entry-admission"]["stock"]
         and receipt["restoration"]["sha256"] == originals["entry-restoration"]["stock"]
         and receipt["route"] == stages["deployment"]["plan"]["route"],
         "training collection or rollback belongs to another plan")
    need({name: row["link"] for name, row in deployment["targets"].items() if row["link"]}
         == capture["providers"], "training deployment payload and capture provider inventory differ")
    scope = stages["validate"].keys()
    generated = stages["generate"]
    need(generated.keys() == {package + "/" + role for package in scope
                             for role in ("training", "collected", "generated", "release")}, "incomplete generation export")
    for package in scope:
        training, collected, generation, release = (generated[package + "/" + role]
                                                    for role in ("training", "collected", "generated", "release"))
        expected = check_device_run(receipt["route"], training, collected, generation, release)
        check_capture_ref(collected, originals["train"]["capture"])
        plan = stages["signing"][package + "/plan"]
        result = stages["validate"][package]["inputs"]
        need(all(result.get(key) == value for key, value in expected.items())
             and all(plan[role]["sha256"] == originals["generate"][package + "/" + role]
                     for role in ("training", "collected", "generated", "release")),
             f"{package}: collect, generation or Release inputs are from another run")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("signed", type=Path, nargs="?")
    parser.add_argument("--in-boot", action="store_true", help="verify an in-boot measurement receipt directory")
    parser.add_argument("--historical-export", action="store_true",
                        help="verify transport hashes, recorded links and signed bytes of an older export")
    args = parser.parse_args()
    if args.in_boot == bool(args.signed) or (args.in_boot and args.historical_export):
        parser.error("provide a signed order group or use --in-boot")
    try:
        if args.in_boot:
            from measurement_gate import verify_in_boot
            count = verify_in_boot(args.evidence)
        else:
            count = verify(args.evidence, args.signed, historical_export=args.historical_export)
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(1, f"device receipt verification: {error}\n")
    print(f"{count} in-boot samples PASS" if args.in_boot else
          f"Receipt chain and {count} published orders PASS")


if __name__ == "__main__":
    main()
