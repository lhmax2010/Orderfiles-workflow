"""Use real package, process and link evidence to generate and validate native orders."""
import os
from pathlib import Path
import shlex
import subprocess
from tempfile import TemporaryDirectory
from uuid import uuid4

from alias_groups import bind_groups
from arm_gate import compare as compare_arm
from build import build_stage
from collect import run_scene
from core import Inputs, SCHEMA, layout_ranks, make_generation, verify_generation
from dependencies import dependency_lock
from exclusion_policy import validate_placement
from identity import cmake_depfile_target, project_build_path
from native_link import compare_native_closures
from native_map import recover_map, retained_map
from pages import outline_pages, pages_for_layout
from provenance import artifact, descriptor, digest, need, read, sha, write
from release_validator import compare_segments, live_sections
from replay import abi, layout


def bind_cmake_depfile_targets(side, root):
    """Wire retained compiler and CMake evidence into the portable target manifest."""
    objects = []
    for item in side["objects"]:
        row, tu = dict(item), dict(item["tu"])
        row["tu"] = tu
        objects.append(row)
        if "original_depfile" not in tu or "cmake_depfile_target" in tu:
            continue
        depfile = artifact(root, tu["original_depfile"])
        target, = shlex.split(depfile.read_text().replace("\\\n", " ").splitlines()[0].partition(":")[0])
        guest, tree = Path(tu["build_cwd"]), Path(tu.get("source_root", tu["build_cwd"]))
        cwd, obj = (root / tu["cwd"]).resolve(), (root / row["object"]["path"]).resolve()
        if project_build_path(cwd, guest, tree, target) == obj:
            continue
        bases = []
        for parent in guest.parents:
            if not parent.is_relative_to(tree) or project_build_path(cwd, guest, tree, parent / target) != obj:
                continue
            cache = project_build_path(cwd, guest, tree, parent / "CMakeCache.txt")
            if cache.is_file() and f"CMAKE_CACHEFILE_DIR:INTERNAL={parent}" in cache.read_text().splitlines():
                bases.append((parent, cache))
        if len(bases) == 1:
            (parent, cache), = bases
            tu["cmake_depfile_target"] = {"base": str(parent), "cache": descriptor(cache),
                                          "compile_record": descriptor(depfile.with_name("record.json"))}
            cmake_depfile_target(root, tu, obj, row["object"]["sha256"], target, cwd, guest, tree)
    return {**side, "objects": objects}


def policy_modes(profile):
    return {key: profile["policy"].get(key, True)
            for key in ("strict_total_limit", "alias_groups", "comdat_prevailing")}


def check_generation_modes(profile, manifest, site, resolve):
    from core import manifest_policy_modes
    from exclusion_policy import POLICY

    document = read(manifest)
    exclusion = document.get("exclusion_policy")
    limit = document.get("non_inline_limit_percent", 2)
    need(manifest_policy_modes(document) == policy_modes(profile)
         and exclusion in (None, POLICY) and bool(exclusion) == profile["policy"]["exclude_and_record"]
         and type(limit) is int and limit == profile["policy"]["non_inline_limit_percent"],
         "Generation exclusion modes differ from the package")
    configured = site.get("unique_linkage_proofs", {}).get(document["dso_name"])
    locked = document.get("naming_proof")
    need((configured is None) == (locked is None)
         and (configured is None or sha(resolve(configured)) == locked["sha256"]),
         "Generation naming proof differs from site approval")


def order_contract(manifest, order):
    """Derive the Release signing contract from the retained manifest and order bytes."""
    from core import manifest_policy_modes

    document = read(manifest)
    return {"manifest_sha256": sha(manifest), "order_sha256": sha(order),
            "modes": manifest_policy_modes(document), "naming_proof": document.get("naming_proof")}


def check_order_contract(release, name, manifest, order):
    need(read(manifest)["dso_name"] == name
         and release["order_contracts"].get(name) == order_contract(manifest, order),
         "Release order contract differs from the generated target and order")


def device_validation_inputs(profile, baseline, generated, release):
    return {key: digest(value) for key, value in (
        ("profile", profile), ("baseline", baseline), ("generated", generated), ("release", release))}


def device_run_inputs(route, training, collected):
    return {"route": route, "training_sha256": digest(training), "collected_sha256": digest(collected)}


def check_device_run(route, training, collected, generated, release):
    expected = device_run_inputs(route, training, collected)
    need(route in ("entry", "temporal") and training.get("stage") == route
         and training.get("status") == "PASS" and collected.get("status") == "PASS"
         and collected.get("route") == route and collected.get("training_sha256") == expected["training_sha256"]
         and all(scene in collected for scene in ("TRAIN", "HELD_OUT"))
         and generated.get("device_run") == release.get("device_run") == expected,
         "route, training and collection receipts do not bind this Release")
    return expected


def device_report_inputs(profile, baseline, generated, release, route, training, collected):
    return {**device_validation_inputs(profile, baseline, generated, release),
            **check_device_run(route, training, collected, generated, release)}


def require_page_coverage(report, targets):
    rows = report.get("pages")
    need(isinstance(rows, list)
         and all(isinstance(row, dict) and row.get("status") == "MEASURED"
                 and "target" in row and "scene" in row for row in rows)
         and len(rows) == len(targets) * 2
         and {(row["target"], row["scene"]) for row in rows}
         == {(name, scene) for name in targets for scene in ("TRAIN", "HELD_OUT")},
         "required page observations are missing or UNOBSERVED")


def target_manifest(profile, training, base, records, name, out, mode, scene, *, site=None):
    need(records and all(r["scene"] == scene.lower() for r in records), "capture scene differs")
    selected = read(training)["links"][name]
    capture = out / "capture.json"
    phase = {"kind": "NONE"}
    kind = "g" if mode == "entry" else "n"
    write(capture, {"mode": kind, "provider": name, "build_id": selected["deployment"]["packaged_build_id"],
                    "phase_event": phase, "records": records})
    observed = {"format": "entry-v1" if kind == "g" else "temporal-capture-v1",
                "capture": descriptor(capture), "phase_event": phase, "provider": name,
                "workloads": [{"scenario": scene.lower(), "repetitions": len(records)}]}
    if kind == "g":
        observed["objdump"] = descriptor(Path(os.environ["ORDERFILE_OBJDUMP"]))
    policy = profile["policy"]
    modes = policy_modes(profile)
    site = site or {}
    training_side = selected["side"]
    release_side = base["links"][name]["side"]
    naming = site.get("unique_linkage_proofs", {}).get(name)
    from naming_binding import requires_proof
    need(not requires_proof(out, release_side) or naming, "selected DSO uses unique linkage names without an approved proof")
    if naming:
        from naming_binding import verify_binding
        naming = descriptor(verify_binding(out, naming, name, release_side))
    if kind == "g" and policy["exclude_and_record"] and (modes["alias_groups"] or modes["comdat_prevailing"]):
        proofs = site.get("native_map_proofs", {}).get(name, {})
        if proofs or profile["build_system"] == "cmake":
            def exact(side, role):
                projected = (retained_map(out, side, proofs[role], site) if role in proofs
                             else recover_map(out, side, out / (role + "-map"), site=site))
                return {**projected, "native_map": side["map"]}
            training_side, release_side = exact(training_side, "training"), exact(release_side, "release")
    if naming:
        from naming_binding import exact_spelling
        release_side = exact_spelling(out, release_side, naming, name, out / "naming-map", profile["architecture"])
    target = out / "target.json"
    roots = {}
    for role, side in (("training", training_side), ("release", release_side)):
        local, guest = set(), set()
        for obj in side["objects"]:
            tu = obj["tu"]
            path = Path(tu["source"]["path"])
            logical = Path(tu["id"])
            if path.is_absolute() and path.parts[-len(logical.parts):] == logical.parts and "source_root" in tu:
                local.add(path.parents[len(logical.parts)-1])
                guest.add(tu["source_root"])
        if len(local) == len(guest) == 1:
            roots[role + "_root"] = str(local.pop())
            roots[role + "_dwarf_root"] = guest.pop()
    from toolchain import tool_version
    roles = {"lld":"LLD","readelf":"READELF"}
    if mode=="temporal":
        roles["llvm_profdata"]="PROFDATA"
    versions = {k:tool_version(subprocess.check_output([os.environ["ORDERFILE_"+v],"--version"],text=True))
                for k,v in roles.items() if k!="readelf"}
    write(target, {"schema": SCHEMA, "tool_versions":versions, **({"identity_proofs": roots} if len(roots) == 4 else {}), "architecture": profile["architecture"], "dso_name": name,
                   "strategy": "google" if kind == "g" else "llvm-bp",
                   "training": {**bind_cmake_depfile_targets(training_side, out), "deployment": descriptor(training)},
                   "release": bind_cmake_depfile_targets(release_side, out), "profile": observed,
                   "tools": {k: descriptor(Path(os.environ["ORDERFILE_" + env])) for k, env in roles.items()},
                   "exclusion_policy": "exclude-and-record-v1" if policy["exclude_and_record"] else None,
                   "non_inline_limit_percent": policy["non_inline_limit_percent"], **modes,
                   **({"naming_proof": naming} if naming else {})})
    return target


def generate(profile, training, base, capture, out, mode, *, site=None):
    need(capture["scene"] == "TRAIN", "generation requires TRAIN capture")
    targets = {}
    for name in base["links"]:
        lane = out / name
        lane.mkdir()
        try:
            records = capture["raw"].get(name)
            need(records, "no observed Training event for target")
            target = target_manifest(profile, training, base, records, name, lane, mode, "TRAIN", site=site)
            data = Inputs(target)
            token = uuid4().hex
            make_generation(lane, data, token, dependency_lock(data))
            verify_generation(lane, data, dependency_lock(data))
            targets[name] = {"selection": "ORDERED", "target": descriptor(target),
                             "order": descriptor(lane / "generation/release.order")}
        except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
            targets[name] = {"selection": "BASELINE", "reason": str(error)}
    no_device_coverage = profile["collection"] == "device-sdb" and all(
        r.get("reason") == "no observed Training event for target" for r in targets.values()
    )
    need(no_device_coverage or any(r["selection"] == "ORDERED" for r in targets.values()),
         "identity gates blocked all targets")
    return {"status": "PASS", "targets": targets}


def validate_native(profile, site, base, generated, release, out):
    need(base["source"] == release["source"] and base["config_sha256"] == release["config_sha256"],
         "changed product sources or build configuration")
    from build_id_gate import check_stage_injection
    check_stage_injection(base, release)
    need(release.get("order_contracts", {}).keys() == {
        name for name, row in generated["targets"].items() if row["selection"] == "ORDERED"},
        "Release order mode receipt inventory differs")
    result = {}
    same_run = {name: (link["side"]["elf"], release["links"][name]["side"]["elf"])
                for name, link in base["links"].items() if name in release["links"]}
    for name, left in base["links"].items():
        right = release["links"][name]
        b, r = left["side"], right["side"]
        candidate = generated["targets"][name]
        selected = candidate["selection"] == "ORDERED"
        order = artifact(out, candidate["order"]) if selected else None
        native_order = None
        if order is not None:
            # GBS stages the admitted bytes under the scoped guest target basename.
            native_order = out / (name + ".order")
            native_order.symlink_to(order.resolve(strict=True))
        verified = []
        size = compare_native_closures(artifact(out, b["closure"]), artifact(out, r["closure"]), native_order,
                                       same_run=same_run, verified=verified)
        sides = [(artifact(out, side["elf"]), artifact(out, side["map"])) for side in (b, r)]
        deployed = [artifact(out, entry["packaged_elf"]) for entry in (left, right)]
        need(left["variant"] == right["variant"], "Release changed variant")
        row = {"selection": candidate["selection"], "closure_members": size}
        if verified:
            row["same_run_dso_interfaces"] = verified
        result[name] = row
        if not selected:
            need(all(b[k]["sha256"] == r[k]["sha256"] for k in ("elf", "map"))
                 and left["packaged_elf"]["sha256"] == right["packaged_elf"]["sha256"], "Baseline fallback changed")
            continue
        manifest = artifact(out, candidate["target"])
        inputs = Inputs(manifest)
        check_generation_modes(profile, manifest, site, lambda ref: artifact(out, ref))
        need(release["order_contracts"][name] == order_contract(manifest, order),
             "Release used a different exclusion mode, naming proof or order")
        verify_generation(manifest.parent, inputs, dependency_lock(inputs))
        ranks = order.read_text().splitlines()
        readelf = Path(os.environ["ORDERFILE_READELF"])
        need(abi(deployed[0], readelf) == abi(deployed[1], readelf), "packaged ABI differs")
        compare_segments(*deployed)
        (be, bm), (re, rm) = sides
        compare_segments(be, re)
        need(live_sections(bm) == live_sections(rm), "live input sections changed")
        if inputs.alias_exclusions or inputs.comdat_prevailing:
            need(profile["architecture"] == "armv7l", "combined alias layout needs an admitted native validator")
            bm = inputs.release["map"]
            retained = site.get("candidate_map_proofs", {}).get(name)
            rm = artifact(out, (retained_map(out, r, retained, site) if retained else
                          recover_map(out, r, out / name / "release-map", site=site))["map"])
            sides = [(be, bm), (re, rm)]
        if profile["architecture"] == "armv7l":
            view = out / name
            for role, (elf, mapping) in zip(("baseline", "ordered"), sides):
                folder = view / role
                folder.mkdir(parents=True)
                (folder / name).symlink_to(elf)
                (folder / "link.map").symlink_to(mapping)
            inspection_ranks, aliases = layout_ranks(manifest.parent, inputs, order)
            row["layout"] = layout(view, name, inspection_ranks, readelf, aliases=aliases,
                                   alias_placement=inputs.alias_exclusions)
            row["architecture"] = compare_arm(*sides, ranks, readelf)
        else:
            row["architecture"] = dict.fromkeys(("veneer", "BTI_PAC", "eh_frame"), "NOT_VALIDATED")
        if inputs.exclusion_policy:
            policy = read(manifest.parent / "generation/exclusions.json")
            row["exclusion_placement"] = validate_placement({"map": bm}, {"elf": re, "map": rm}, ranks,
                                                            policy["excluded"], comdat=policy.get("ranked_comdat"))
    return result


def validate(profile, site, base, generated, release, out, *, route=None, training=None, collected=None):
    device = profile["collection"] == "device-sdb"
    if device:
        ref = site.get("device_release_receipts", {}).get(route)
        need(ref is not None, "device Release deployment, HELD_OUT and stock recovery receipts are required")
        need(isinstance(training, dict) and isinstance(collected, dict), "missing device TRAIN/collect validation inputs")
        expected = device_report_inputs(profile, base, generated, release, route, training, collected)
    result = validate_native(profile, site, base, generated, release, out)
    if device:
        from device_release import verify_device_release
        need(profile["architecture"] == "armv7l", "device native architecture gate NOT_VALIDATED")
        receipt = artifact(out, ref)
        need(read(receipt).get("route") == route, "device deployment receipt belongs to another route")
        proof = verify_device_release(profile, site, base, release, receipt)
        return {"status": "PASS", "native_status": "PASS", "device_oracle": proof, "targets": result,
                "inputs": expected}
    for scene in ("TRAIN", "HELD_OUT"):
        run_scene(profile, site, release, out, scene, "oracle", base["oracle"][scene]["stdout_sha256"])
    return {"status": "PASS" if profile["architecture"] == "armv7l" else "NOT_VALIDATED", "targets": result}


def page_stats(profile, base, training, captures, release, out, mode, *, site=None):
    rows = []
    for scene in ("TRAIN", "HELD_OUT"):
        for name in base["links"]:
            records = captures[scene]["raw"].get(name)
            if not records:
                rows.append({"scene": scene, "status": "UNOBSERVED", "target": name})
                continue
            folder = out / scene / name
            folder.mkdir(parents=True)
            data = Inputs(target_manifest(profile, training, base, records, name, folder, mode, scene, site=site))
            with TemporaryDirectory(dir=folder) as tmp:
                _, traces, info = data.profile.native(data.profdata, Path(tmp))
                names = {name for _, seq in traces for name in seq}
                aliases = info.get("alias_groups", {})
                proof = bind_groups(data.training, data.release, aliases)
                measured, _ = outline_pages(data, names, aliases, proof, include_spans=True)
                pages = pages_for_layout(base["links"][name]["side"], release["links"][name]["side"],
                                         measured["baseline_spans"])
                rows.append({"scene": scene, "target": name, "status": "MEASURED", "observed": len(names),
                             "known": measured["known_outline_identities"], "baseline_pages": measured["baseline_pages"],
                             "release_pages": pages, "baseline_spans": measured["baseline_spans"]})
    return rows
