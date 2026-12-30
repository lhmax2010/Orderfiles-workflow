"""Prepare a same-run device Release from verified build artifacts and a fresh capture."""

from cli import stage_action
from collect import capture_snapshot
from device_release import state
from profile import load
from provenance import artifact, descriptor, need, read, write
from release_device import native_release
from stages import order_contract


def retain_release(root, generated, retained_ref):
    """Reuse only a Release whose already captured order bytes and policy match."""
    retained = read(artifact(root, retained_ref))
    need(retained["status"] == "PASS" and retained["stage"] == "release",
         "retained candidate is not a successful Release")
    contracts = {}
    for name, row in generated["targets"].items():
        if row["selection"] != "ORDERED":
            continue
        manifest = artifact(root, row["target"])
        order = artifact(root, row["order"])
        new = order_contract(manifest, order)
        old = retained["order_contracts"].get(name, {})
        need(all(old.get(key) == new[key] for key in ("order_sha256", "modes", "naming_proof")),
             f"fresh ranks or modes differ for {name}; build a new Release from this Generation")
        contracts[name] = new
    need(contracts.keys() == retained["order_contracts"].keys(), "fresh Release target selection differs")
    return {**retained, "device_run": generated["device_run"], "order_contracts": contracts,
            "retained_build": descriptor(artifact(root, retained_ref))}


def prepare_device_handoff(input_plan, capture_path, output):
    """Use the standard collect/generate stages, then validate the candidate's captured link."""
    plan = read(input_plan)
    route = plan["route"]
    receipt_ref, raw = capture_snapshot(capture_path)
    need(raw["route"] == route and raw["capture"]["route"] == route, "capture route differs from handoff")
    output.mkdir(exist_ok=False)
    groups = []
    restored_boot = read(artifact(capture_path.parent, raw["restoration"]))["boot_id"]
    for group in plan["groups"]:
        source = {key: artifact(input_plan.parent, group[key])
                  for key in ("profile", "site", "baseline", "training", "release")}
        profile = load(source["profile"])
        config = read(source["site"])
        baseline = read(source["baseline"])
        training = read(source["training"])
        need(profile["collection"] == "device-sdb" and training["status"] == "PASS" and training["stage"] == route
             and training["source"] == baseline["source"] and training["config_sha256"] == baseline["config_sha256"],
             "profile, Baseline and training build do not form the approved collection route")
        config["device_capture_receipts"] = {route: str(capture_path.resolve(strict=True))}
        before, after = (state(artifact(capture_path.parent, raw[key]), config, stock=True)
                         for key in ("stock", "restoration"))
        need(len({before["boot_id"], raw["capture"]["boot_id"], after["boot_id"]}) == 3,
             "training and its stock recovery reused a boot")
        run = output/profile["package"]
        run.mkdir()
        history = {"baseline": (baseline, source["baseline"]), "train": (training, source["training"])}
        refs = {key: descriptor(source[key]) for key in ("profile", "baseline", "training")}
        for stage, key in (("collect", "collected"), ("generate", "generated")):
            lane = run/stage
            lane.mkdir()
            result = stage_action(stage, profile, config, route, lane, history)
            path = run/(key + ".json")
            if stage == "collect":
                need(result["device_capture"] == receipt_ref, "collect digest differs from the fresh capture")
            write(path, result)
            refs[key] = descriptor(path)
            history[stage] = result, path
        release = retain_release(run, history["generate"][0], descriptor(source["release"]))
        for key, data in (("release", release), ("site", config)):
            path = run/(key + ".json")
            write(path, data)
            refs[key] = descriptor(path)
        group_plan = run/"report-plan.json"
        write(group_plan, {"route": route, **refs})
        native_release(group_plan, run/"native")
        groups.append({**refs, "native": descriptor(run/"native/native.json")})
    deployment = output/"deployment.json"
    write(deployment, {**plan["deployment"], "route": route, "boot_id": restored_boot,
                       "capture_sha256": receipt_ref["sha256"], "groups": groups})
    return deployment
