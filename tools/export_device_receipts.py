"""Export a fresh device pilot's private receipt chain for strict offline verification."""

import argparse
from hashlib import sha256
from pathlib import Path
from shutil import copyfile

from verify_device_receipts import ENTRY_STAGES, STAGES
from provenance import artifact, descriptor, need, parse_json, read, sha, write


def export(training, training_plan, candidate, candidate_plan, handoff, reports, signed, output):
    """Preserve the originals unchanged. The index pins the exported bundle and recorded originals."""
    device_path = candidate/"device-release.json"
    device = read(device_path)
    def candidate_artifact(ref):
        return artifact(device_path.parent, ref)
    packages = sorted(path.name for path in reports.iterdir() if (path/"sign-plan.json").is_file())
    need(packages, "report package scope is empty")
    sources = {
        "entry-admission": {"stock": training/"stock-before.json"},
        "entry-deployment": {"plan": training_plan, "inventory": training/"rpm-file-inventory.json"},
        "train": {"capture": training/"receipt.json"},
        "entry-restoration": {"stock": training/"restoration.json"},
        "generate": {package + "/" + role: handoff/package/(role + ".json") if role != "training" else
                     Path(read(handoff/package/"report-plan.json")[role]["path"])
                     for package in packages for role in ("training", "collected", "generated", "release")},
        "admission": {"stock": candidate/"stock-before.json"},
        "deployment": {"plan": candidate_plan, "group": candidate/"deployment-group.json",
                       "inventory": candidate_artifact(device["rpm_inventory"])},
        "boot": {"candidate": candidate/"candidate.json", **{key: candidate_artifact(device[key])
                 for key in ("readiness", "display", "remount")}},
        "held-out": {"scene": candidate/"held-out.json"},
        "restoration": {"stock": candidate/"restoration.json", "deployment": candidate/"device-release.json"},
        "validate": {package: reports/package/"validation.json" for package in packages},
        "report": {package: reports/package/"report.json" for package in packages},
        "signing": {package + suffix: reports/package/file for package in packages
                    for suffix, file in (("/plan", "sign-plan.json"), ("/receipt", "signed/SIGNING.json"))},
    }
    members = read(sources["deployment"]["group"])
    sources["deployment"].update({f"{idx}/{key}": candidate_artifact(row[key])
                                  for idx, row in enumerate(members) for key in ("profile", "baseline", "site", "native")})
    output.mkdir(exist_ok=False)
    originals = output/"originals"
    originals.mkdir()

    def preserve_ref(ref):
        source = candidate_artifact(ref)
        dest = originals/ref["sha256"]
        if not dest.exists():
            copyfile(source, dest)
        need(sha(dest) == ref["sha256"], "candidate artifact changed while exporting")

    for key in ("warm_hooks", "warm_archive", "retry_records", "approved_plan"):
        if key in device:
            preserve_ref(device[key])
    for package in packages:
        signing_plan = reports/package/"sign-plan.json"
        ref = read(signing_plan)["site"]
        preserve_ref(descriptor(artifact(signing_plan.parent, ref)))
    for member in members:
        generated = read(candidate_artifact(member["generated"]))
        for row in generated["targets"].values():
            if row["selection"] == "ORDERED":
                preserve_ref(row["target"])
                target = read(candidate_artifact(row["target"]))
                if "naming_proof" in target:
                    preserve_ref(target["naming_proof"])
        release = read(candidate_artifact(member["release"]))
        for ref in (*release["rpms"].values(), *(row["packaged_elf"] for row in release["links"].values())):
            preserve_ref(ref)

    def preserve(path):
        raw = path.read_bytes()
        pin = sha256(raw).hexdigest()
        dest = originals/pin
        if not dest.exists():
            dest.write_bytes(raw)
        return pin, raw

    rows, previous = [], None
    for stage in ENTRY_STAGES + STAGES:
        group = sources[stage]
        path = output/(stage + ".json")
        pins = {name: preserve(original) for name, original in group.items()}
        bundle = {name: parse_json(raw) for name, (_, raw) in pins.items()}
        renders = {}
        if stage == "held-out":
            for launch in bundle["scene"]["launches"]:
                ref = launch["render_log"]
                pin, _ = preserve(artifact(group["scene"].parent, ref))
                need(pin == ref["sha256"], "render log changed while exporting")
                renders[ref["path"]] = pin
        write(path, bundle)
        current = descriptor(path)["sha256"]
        rows.append({"stage": stage, "input_sha256": previous, "output_sha256": current,
                     "original_receipts_sha256": {name: pin for name, (pin, _) in pins.items()},
                     **({"render_logs": renders} if stage == "held-out" else {})})
        previous = current
    write(output/"index.json", {"schema": "orderfile-device-receipt-export-v2", "stages": rows,
                                "signed_sha256sums": descriptor(signed/"SHA256SUMS")["sha256"]})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("training", "training_plan", "candidate", "candidate_plan", "handoff", "reports", "signed", "output"):
        parser.add_argument(argument, type=Path)
    export(**vars(parser.parse_args()))


if __name__ == "__main__":
    main()
