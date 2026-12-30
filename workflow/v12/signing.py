"""Publish orders from the verified device Release and report receipts."""

from pathlib import Path
import re
from tempfile import TemporaryDirectory

from core import Inputs, verify_generation
from dependencies import dependency_lock
from device_release import verify_device_release
from profile import load
from provenance import artifact, descriptor, need, read, sha, write
from stages import check_generation_modes, check_order_contract, device_report_inputs, require_page_coverage


def sign(plan_path, output, *, namespace=None):
    if namespace is None:
        return verify_and_sign(plan_path, output)
    from catalog import catalogue_lock
    with catalogue_lock(output):
        return verify_and_sign(plan_path, output, namespace=namespace)


def signing_inputs(profile, base, generated, release, validation, report, route, training, collected):
    need(generated["status"] == release["status"] == validation["status"] == report["status"] == "PASS"
         and validation["native_status"] == "PASS", "release and report receipts disagree or are incomplete")
    expected = device_report_inputs(profile, base, generated, release, route, training, collected)
    need(validation.get("inputs") == report.get("inputs") == expected,
         "native validation or report was for a different set of inputs")
    require_page_coverage(report, validation["targets"])
    return expected


def publication_orders(generated, release, validation, resolve_order):
    """Bind the published list bytes and counted ranks to the selected native targets."""
    targets = generated["targets"]
    need(targets.keys() == validation["targets"].keys() == release["links"].keys(),
         "missing or inconsistent published targets")
    orders, digests = {}, {}
    for name, target in targets.items():
        selection = target["selection"]
        proof = validation["targets"][name]
        need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*", name) and proof["selection"] == selection,
             "invalid signing target scope")
        if selection != "ORDERED":
            continue
        order = resolve_order(name, target["order"])
        digest = sha(order)
        count = proof["layout"]["placed_ranks"]
        need(digest == target["order"]["sha256"] == release["order_contracts"][name]["order_sha256"]
             and type(count) is int and count == len(order.read_text().splitlines()),
             "native placement does not cover the generated names")
        orders[name] = order
        digests[name + ".order"] = digest
    need(orders, "missing or inconsistent published targets")
    return orders, dict(sorted(digests.items()))


def verify_and_sign(plan_path, output, *, namespace=None):
    root = plan_path.parent
    plan = read(plan_path)
    paths = {key: artifact(root, plan[key]) for key in ("profile", "site", "baseline", "generated",
                                                       "release", "validation", "report", "training", "collected")}
    profile = load(paths["profile"])
    need(profile["collection"] == "device-sdb", "device signing requires the device-sdb profile")
    site, base, generated, release, validation, report = (read(paths[k]) for k in (
        "site", "baseline", "generated", "release", "validation", "report"))
    need(paths["validation"] == artifact(root, report["validation"]),
         "release and report receipts disagree or are incomplete")
    route = plan.get("route")
    expected = signing_inputs(profile, base, generated, release, validation, report, route,
                              read(paths["training"]), read(paths["collected"]))
    oracle = validation["device_oracle"]
    device = artifact(root, oracle["receipt"])
    need(read(device).get("route") == route and oracle == verify_device_release(profile, site, base, release, device),
         "candidate or restoration evidence has changed since validation")
    orders, digests = publication_orders(generated, release, validation, lambda name, ref: artifact(root, ref))
    for name, order in orders.items():
        result = generated["targets"][name]
        manifest = artifact(root, result["target"])
        inputs = Inputs(manifest)
        check_generation_modes(profile, manifest, site, lambda ref: artifact(root, ref))
        receipt, _ = verify_generation(manifest.parent, inputs, dependency_lock(inputs))
        need(name == inputs.name and sha(order) == receipt["outputs"]["release.order"],
             "native placement does not cover the generated names")
        check_order_contract(release, name, manifest, order)
    receipt = {"status": "PASS", "sha256": digests, "validation": descriptor(paths["validation"]),
               "release": descriptor(paths["release"]), "report": descriptor(paths["report"]),
               "route": route, "inputs": expected, "training": descriptor(paths["training"]),
               "collected": descriptor(paths["collected"])}
    if namespace is not None:
        from catalog import publish_orders
        publish_orders(output, {}, orders, namespace, receipt=receipt, locked=True)
        return digests
    need(not output.exists(), "refusing to overwrite an existing signed directory")
    with TemporaryDirectory(dir=output.parent, prefix=".signed-") as tmp:
        staging = Path(tmp)/"signed"
        staging.mkdir()
        for name, order in orders.items():
            path = staging/(name + ".order")
            path.write_bytes(order.read_bytes())
            need(sha(path) == digests[path.name], "verified Release order bytes changed before publication")
        (staging/"SHA256SUMS").write_text("".join(f"{value}  {name}\n" for name, value in digests.items()))
        write(staging/"SIGNING.json", receipt)
        staging.rename(output)
    return digests
