"""Recheck retained A, instrumented, and Release ELF evidence without a build."""

from hashlib import sha256
from pathlib import Path, PurePosixPath

from build_id_gate import (INJECTED, OPTION, build_id, check_a, check_b, check_b_from_builds,
                           check_c, check_d, check_naming_a, check_stage_injection, elf_shape,
                           link_inputs, no_build_id_stock, prove_injection_graph, relink_captured_sibling)
from native_map import worker_inputs
from profile import load
from provenance import artifact, artifact_path, descriptor, need, parse_json, read, sha, write


def pinned_json(path, expected, reason):
    need(path.is_file(), reason)
    raw = path.read_bytes()
    need(sha256(raw).hexdigest() == expected, reason)
    return parse_json(raw)


def verify_group(root, plan, route, out, approvals):
    profile = load(artifact(root, plan["profile"]))
    approval = approvals.get(profile["package"])
    need(isinstance(approval, dict) and "bootstrap_sha256" in approval
         and approval["bootstrap_sha256"] == plan["bootstrap"]["sha256"],
         "retained Bootstrap is not covered by the site approval record")
    site_pin = approval.get("site_sha256")
    need(site_pin is not None and site_pin == plan["site"]["sha256"],
         "retained site SHA256 differs from the site approval record")
    approved = pinned_json(artifact_path(root/plan["site"]["path"]), site_pin,
                           "retained site SHA256 differs from the site approval record")
    captured = pinned_json(artifact_path(root/plan["bootstrap"]["path"]), approval["bootstrap_sha256"],
                           "retained Bootstrap SHA256 differs from the site approval record")["site"]
    snapshot = {stage: read(artifact(root, plan[stage])) for stage in ("baseline", "training", "release")}
    before = snapshot["baseline"]
    targets = {item["soname"] for item in profile["targets"]}
    need(targets and targets == plan["stock"].keys(), "retained stock target scope differs")
    for key, stage in (("baseline", "baseline"), ("training", route), ("release", "release")):
        receipt = snapshot[key]
        need(receipt["status"] == "PASS" and receipt["stage"] == stage
             and receipt["links"].keys() == targets and
             (receipt["source"], receipt["config_sha256"]) == (before["source"], before["config_sha256"]),
             f"retained {key} build scope or provenance differs")
    site = {**approved, **captured}
    need({row["sha256"] for row in site["guest_compilers"].values()} ==
         set(captured["toolchain"]["compilers"].values()), "approved guest compiler inventory differs from Bootstrap")
    ordinary_path = artifact(root, plan["ordinary"])
    ordinary = read(ordinary_path)
    recorded_baseline = before.get("build_id_deviation")
    meson = profile["build_system"] == "meson"
    need(ordinary.keys() == targets and profile["architecture"] == site["architecture"]
         and (recorded_baseline is not None and recorded_baseline.keys() == targets
              or meson and recorded_baseline is None),
         "retained ordinary or Baseline proof scope differs")
    approved_stock = no_build_id_stock(profile, site) if recorded_baseline is None else {}
    need(recorded_baseline is not None or approved_stock.keys() == targets,
         "retained Baseline without an admission report requires approved stock for every target")

    rows, selected, ordinary_links = {}, {}, {}
    stage_policies = {key: {} for key in snapshot}
    for name in sorted(targets):
        stock = artifact(root, plan["stock"][name])
        stock_pin = sha(stock)
        expected_stock = (recorded_baseline[name]["a"]["stock_packaged_sha256"]
                          if recorded_baseline is not None else approved_stock[name])
        need(not build_id(stock) and stock_pin == expected_stock,
             f"retained stock digest or absent Build ID proof differs: {name}")
        witness = ordinary[name]
        old, packaged = (artifact(ordinary_path.parent, witness[key]) for key in ("ordinary", "ordinary_packaged"))
        baseline_side = before["links"][name]["side"]
        naming = witness.get("naming_debuglink")
        configured = site.get("naming_debuglink_proofs", {}).get(name)
        need((naming is None) == (configured is None) and (naming is None or
             artifact(ordinary_path.parent, naming) == artifact(root, configured)),
             "retained naming debuglink evidence differs from site approval")
        a = (check_naming_a(ordinary_path.parent, name, stock, old, packaged, naming,
                            baseline_side=baseline_side)
             if naming is not None else check_a(stock, old, packaged))
        need(recorded_baseline is None
             or a["ordinary_pre_strip_sha256"] == recorded_baseline[name]["a"]["ordinary_pre_strip_sha256"],
             f"ordinary output is outside retained Baseline proof: {name}")
        if meson:
            ordinary_elf, _, _, _, native_ordinary, _ = worker_inputs(root, witness["side"])
            need(sha(ordinary_elf) == sha(old) and not build_id(old) and not native_ordinary["deviations"]
                 and native_ordinary["selected"] and native_ordinary["soname"] == name,
                 f"retained ordinary Meson link scope differs: {name}")
            ordinary_links[name] = native_ordinary, artifact(root, witness["side"]["closure"])
        d = {}
        for key, receipt in snapshot.items():
            link = receipt["links"][name]
            linked, _, worker, _, native, _ = worker_inputs(root, link["side"])
            rpmpayload = artifact(root, link["packaged_elf"])
            need(Path(receipt["worker"]).resolve() == worker and native["selected"]
                 and native["soname"] == name and link["deviations"] == [INJECTED]
                 and link["variant"] == before["links"][name]["variant"],
                 f"retained {key} native scope differs: {name}")
            need(native.get("stock_no_build_id_sha256", stock_pin) == stock_pin,
                 f"recorded {key} stock digest differs: {name}")
            actual_ids = build_id(linked), build_id(rpmpayload)
            deployment = link["deployment"]
            need(deployment["status"] == "PASS"
                 and actual_ids == (deployment["link_build_id"], deployment["packaged_build_id"]),
                 f"recorded {key} deployment Build ID differs: {name}")
            d[key] = check_d({**native, "stock_no_build_id_sha256": stock_pin}, *actual_ids)
            need(link.get("build_id_injection", d[key]) == d[key], "retained Build ID stage policy differs")
            stage_policies[key][name] = d[key]
            if key == "baseline":
                selected[name] = native
        baseline = artifact(root, before["links"][name]["side"]["elf"])
        output = (PurePosixPath(site["guest_build_root"])/selected[name]["output"]).as_posix().lstrip("/")
        rows[name] = {"soname": name, "deviation": INJECTED, "output_in_closure": output,
                      "ordinary": descriptor(old), "baseline": descriptor(baseline), "a": a,
                      "c": check_c(elf_shape(old), elf_shape(baseline)),
                      "d": {"status": "PASS" if all(row["status"] == "PASS" for row in d.values()) else "FAIL",
                            "stages": d}, "baseline_policy": d["baseline"]}

    def compare(name, prove):
        archive = artifact(root, before["links"][name]["side"]["closure"])
        if meson:
            plain, plain_archive = ordinary_links[name]
            injected = selected[name]
            need(plain["linker"] == injected["linker"]
                 and plain["actual_argv"] == [arg for arg in injected["actual_argv"] if arg != OPTION],
                 "retained Meson linker or native arguments differ beyond Build ID injection")
            return check_b(plain["argv"], [*injected["argv"], OPTION], link_inputs(plain_archive),
                           link_inputs(archive), prove_sibling=prove)
        return check_b_from_builds(Path(site["ordinary_worker"]), site["guest_build_root"],
                                   Path(site["evidence_dir"])/name/"link.tar", selected[name],
                                   archive, site=site, prove_sibling=prove)

    def relink(name, folder):
        return relink_captured_sibling(root, before["links"][name]["side"], Path(rows[name]["ordinary"]["path"]),
                                       folder, site)

    checked = prove_injection_graph(rows, compare, out, relink=relink)
    if all(row[key]["status"] == "PASS" for row in checked.values() for key in ("a", "b", "c", "d")):
        # Restore legacy proof metadata only in a new admission receipt after checking actual bytes.
        admitted = {stage: {**build, "links": {name: {**link, "build_id_injection": stage_policies[stage][name]}
                                             for name, link in build["links"].items()}}
                    for stage, build in snapshot.items()}
        admitted["baseline"]["build_id_deviation"] = checked
        for stage in ("training", "release"):
            check_stage_injection(admitted["baseline"], admitted[stage])
        write(out/"admitted-builds.json", admitted)
    return profile["package"], checked


def verify_retained(plan_path, output, site_approvals, approved_sha256):
    approval = pinned_json(site_approvals, approved_sha256, "site approval record SHA256 differs from the approved digest")
    need(isinstance(approval, dict) and approval.get("schema") == "orderfile-retained-site-approvals-v1"
         and isinstance(approval.get("packages"), dict), "invalid retained site approval record")
    plan = read(plan_path)
    route = plan["route"]
    need(route in ("entry", "temporal") and isinstance(plan["groups"], list) and plan["groups"],
         "invalid retained Build ID verification plan")
    output.mkdir(exist_ok=False)
    groups, dependencies = {}, {}
    for index, group in enumerate(plan["groups"], 1):
        package, rows = verify_group(plan_path.parent, group, route, output/f"package-{index:02d}", approval["packages"])
        need(package not in groups, "duplicate verification package")
        groups[package] = rows
        dependencies[package] = read(output/f"package-{index:02d}"/"dependency-order.json")
    passed = all(r[key]["status"] == "PASS" for rows in groups.values() for r in rows.values()
                 for key in ("a", "b", "c", "d"))
    receipt = {"status": "PASS" if passed else "FAIL", "route": route, "groups": groups,
               "dependency_groups": dependencies, "site_approvals_sha256": approved_sha256}
    write(output/"retained-build-id.json", receipt)
    return receipt
