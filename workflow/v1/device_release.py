"""Validate retained candidate deployment, held-out rendering and stock recovery."""

from pathlib import Path
import re

from collect import check_device_restoration
from device_hooks import archive_receipt, verify_warm_hooks, warm_manifest
from device_sdb import check_mount, check_rpm_package_scope, mount_options
from privilege_boot import BOOT_RACE, PrivilegeBootProof, admitted
from provenance import artifact, descriptor, digest, need, read, sha

SCHEMA = "orderfile-device-release-v12"


def state(path, site, stock=False):
    data = read(path)
    required = {"serial", "image", "boot_id", "uid", "root_mount", "root_mount_line", "apps",
                "packages", "elf", "rpm_verify", "hooks", "failed_units", "privilege_checker"}
    need(required <= data.keys() and data["uid"] == 5001 and data["root_mount"] == "ro"
         and data["apps"] and data["packages"] and data["elf"] and data["rpm_verify"],
         "incomplete candidate or stock device state")
    proof = data["privilege_checker"]
    need(proof["boot_id"] == data["boot_id"] and proof["failed_units"] == data["failed_units"]
         and admitted(proof) == proof["status"], "candidate or stock privilege proof differs")
    if proof["status"] == BOOT_RACE:
        approved = site.get("privilege_checker", {})
        need({"commands", "commands_sha256", "database_sha256"} <= approved.keys(),
             "missing site approval of the privilege checker commands and databases")
        checker = PrivilegeBootProof(approved["commands"], approved["database_sha256"],
                                     commands_sha256=approved["commands_sha256"])
        need(proof["pinned_sha256"] == checker.hashes, "privilege checker database hashes differ from site approval")
    if isinstance(data["apps"], dict):
        need(all(len(pids) == 1 for pids in data["apps"].values()), "resident application count differs")
    elif stock:
        need(data.get("resident_app_pid_counts") == dict.fromkeys(data["apps"], 1),
             "stock restoration resident PID proof is missing")
    data["apps"] = sorted(data["apps"])
    return data


def rollback_projection(data):
    fields = ("serial", "image", "boot_id", "uid", "root_mount", "root_mount_line", "apps",
              "packages", "elf", "rpm_verify", "hooks", "failed_units", "privilege_checker")
    return {**{k: data[k] for k in fields}, "failed_unit_policy": data["privilege_checker"]["status"]}


def check_candidate_identity(before, candidate, readiness=None):
    """Require the admitted device and image, including the candidate readiness observation."""
    for key in ("serial", "image"):
        need(isinstance(before.get(key), str) and before[key] and candidate.get(key) == before[key],
             f"candidate differs in {key}")
        if readiness is not None:
            need(readiness.get(key) == candidate[key], f"candidate readiness differs in {key}")
    if readiness is not None:
        need(readiness["boot_id"] == candidate["boot_id"]
             and readiness["failed_units"] == candidate["failed_units"],
             "candidate readiness boot or failed units differ")


def deployed_group(resolve, contract, profile, site, base, release):
    if "group" not in contract:
        return [(profile, site, release)]
    from profile import load
    from stages import device_validation_inputs
    group = []
    current = 0
    for item in read(resolve(contract["group"])):
        member = load(resolve(item["profile"]))
        lane = {key: read(resolve(item[key])) for key in ("site", "baseline", "generated", "release", "native")}
        compiled = lane["release"]
        recorded = device_validation_inputs(member, lane["baseline"], lane["generated"], compiled)
        need(member["collection"] == "device-sdb" and member["architecture"] == profile["architecture"]
             and member["workloads"]["HELD_OUT"] == profile["workloads"]["HELD_OUT"]
             and lane["baseline"]["oracle"]["HELD_OUT"]["stdout_sha256"] == base["oracle"]["HELD_OUT"]["stdout_sha256"]
             and lane["native"]["status"] == "PASS" and lane["native"]["inputs"] == recorded
             and lane["native"]["targets"].keys() == compiled["links"].keys(), "co-deployed Release proof differs")
        if member["package"] == profile["package"]:
            need(member == profile and compiled == release and lane["baseline"] == base,
                 "validated Release differs from candidate deployment member")
            current += 1
        group.append((member, lane["site"], compiled))
    need(current == 1 and len({member["package"] for member, _, _ in group}) == len(group),
         "co-deployment package scope is missing or ambiguous")
    return group


def verify_device_release(profile, site, base, release, receipt, *, resolve=None, approved_plan=None):
    """Validate the same candidate gate against live receipts or a private offline export."""
    if resolve is None:
        def resolve(ref):
            return artifact(receipt.parent, ref)

    contract = read(receipt)
    need(contract["schema"] == SCHEMA, "unknown device Release evidence schema")
    roles = ("stock_before", "stock_after", "candidate", "readiness", "held_out", "display", "remount")
    need(set(roles) <= contract.keys(), "missing candidate deployment, HELD_OUT or stock recovery receipts")
    files = {key: resolve(contract[key]) for key in roles}
    before, after = state(files["stock_before"], site), state(files["stock_after"], site, stock=True)
    candidate = state(files["candidate"], site)
    if "approved_plan" in contract:
        recorded_plan = read(resolve(contract["approved_plan"]))
        need(approved_plan is None or approved_plan == recorded_plan, "candidate uses a different approved plan")
        approved_plan = recorded_plan
    if "group" in contract:
        from release_device import check_deployment_group
        from boot_gate import BootRetryBudget, CANDIDATE_ARM
        need(approved_plan is not None, "candidate approved deployment plan is missing")
        need("rpm_inventory" in contract, "candidate RPM package inventory is missing")
        inventory = read(resolve(contract["rpm_inventory"]))
        check_rpm_package_scope(inventory, approved_plan["stock_rpms"], CANDIDATE_ARM)
        need(approved_plan["route"] == contract["route"] and approved_plan["boot_id"] == before["boot_id"],
             "candidate route or admission boot differs from approved deployment")
        check_deployment_group(approved_plan["groups"], read(resolve(contract["group"])))
        retries = read(resolve(contract["retry_records"])) if "retry_records" in contract else []
        budget = BootRetryBudget(maximum=approved_plan["remaining_boot_retries"])
        budget.verify(contract["reboot_retries"], retries, arm=CANDIDATE_ARM)
    check_device_restoration(rollback_projection(before), rollback_projection(after))
    need(len({before["boot_id"], candidate["boot_id"], after["boot_id"]}) == 3,
         "candidate and stock boot IDs are not distinct")
    check_mount(candidate, mount_options(before["root_mount_line"]))
    readiness = read(files["readiness"])
    check_candidate_identity(before, candidate, readiness)
    need(readiness["privilege_checker"] == candidate["privilege_checker"],
         "candidate readiness privilege proof differs")
    for key in ("packages", "rpm_verify", "apps"):
        need(candidate[key] == before[key], f"candidate differs in {key}")
    if "group" in contract or {"warm_hooks", "warm_archive"} & contract.keys():
        if approved_plan is not None:
            need("warm_archive" in approved_plan and "warm_archive" in contract
                 and contract["warm_archive"]["sha256"] == approved_plan["warm_archive"]["sha256"],
                 "candidate warm archive differs from the approved plan")
        warmed = read(resolve(contract["warm_hooks"]))
        payload = resolve(contract["warm_archive"])
        files_present = [name for name in warmed["roots"].values() if name in warmed["entries"]]
        need(warm_manifest(before["hooks"], warmed)
             and archive_receipt(payload.read_bytes(), warmed["roots"], files_present) == warmed["entries"],
             "candidate warm hook archive differs")
        verify_warm_hooks(warmed, candidate["hooks"])
    else:
        need(candidate["hooks"] == before["hooks"], "candidate differs in hooks")
    aliases = contract.get("aliases")
    if aliases is not None:
        need(all(state["aliases"] == aliases for state in (before, candidate, after)),
             "candidate or restored installed aliases differ")
    expected, paths, rpms = {}, {}, {}
    from build import installed_path
    for member, member_site, compiled in deployed_group(resolve, contract, profile, site, base, release):
        for name, row in compiled["links"].items():
            logical = installed_path(member, member_site, name)
            path = aliases[logical] if aliases is not None else logical
            need(path in before["elf"] and name not in expected and path not in paths.values()
                 and Path(path).parent == Path(logical).parent and (path == logical or path.startswith(logical + ".")),
                 "candidate path does not uniquely bind a stock ELF")
            payload = resolve(row["packaged_elf"])
            expected[name] = {"path": logical, "sha256": sha(payload), "build_id": row["deployment"]["packaged_build_id"]}
            paths[logical] = path
            need(candidate["elf"][path] == [sha(payload), before["elf"][path][1]],
                 "candidate installed hash or SMACK differs")
        need(compiled["rpms"] and not rpms.keys() & compiled["rpms"].keys(), "ambiguous candidate RPM scope")
        rpms.update({name: sha(resolve(ref)) for name, ref in compiled["rpms"].items()})
    need(aliases is None or aliases == paths, "candidate alias scope differs")
    need(contract["targets"] == expected, "candidate Build IDs or target scope differ")
    need(set(candidate["elf"]) == set(before["elf"]) and all(candidate["elf"][path] == item
         for path, item in before["elf"].items() if path not in paths.values()),
         "noncandidate device ELF changed")
    need(contract["rpm_sha256"] == rpms, "device deployment RPMs differ from Release")
    if "group" in contract:
        check_rpm_package_scope(inventory, rpms, CANDIDATE_ARM)
    display, remount, held = map(read, (files["display"], files["remount"], files["held_out"]))
    boot = candidate["boot_id"]
    need(all(row["boot_id"] == boot for row in (display, remount, held)), "device evidence belongs to another boot")
    from display import verify_display_receipt
    expected_display = approved_plan["display_baseline"] if approved_plan is not None else None
    verify_display_receipt(display, expected_display, required_mode=site["device_display_mode"])
    need(remount["status"] == "PASS" and all(row["source"] == "BOOT" for row in remount["records"]),
         "unattributed remount in the candidate boot")
    verify_held_out(held, profile["workloads"]["HELD_OUT"], base["oracle"]["HELD_OUT"]["stdout_sha256"],
                    boot, lambda ref: resolve({**ref, "path": str(Path(contract["held_out"]["path"]).parent/ref["path"])}).read_text())
    return {"status": "PASS", "candidate_boot": boot, "stock_after_boot": after["boot_id"],
            "receipt": descriptor(receipt), "evidence": {key: descriptor(path) for key, path in files.items()},
            "targets": {name: expected[name] for name in release["links"]}}


def verify_held_out(held, workload, oracle, boot, render_log):
    """Apply the same candidate launch and first-frame proof online and offline."""
    need(held["boot_id"] == boot, "candidate HELD_OUT belongs to another boot")
    need(held["scene"] == "HELD_OUT" and held["workload_sha256"] == digest(workload)
         and held["stdout_sha256"] == oracle,
         "candidate HELD_OUT differs from baseline oracle or workload")
    argv = workload["argv"]
    need(Path(argv[0]).name == "app_launcher" and argv[1] == "-s" and len(argv) > 2
         and type(workload["repetitions"]) is int and workload["repetitions"] > 0,
         "unsupported held-out app launch contract")
    apps = argv[2:] * workload["repetitions"]
    launches = held["launches"]
    need(isinstance(launches, list) and launches and [row["app_id"] for row in launches] == apps
         and len({row["pid"] for row in launches}) == len(apps),
         "candidate HELD_OUT application sequence differs")
    for row in launches:
        log = render_log(row["render_log"])
        pid = row["pid"]
        need(type(pid) is int and pid > 0 and row["boot_id"] == boot
             and row.get("normal_exit") is True and row.get("exit_observed") is row["normal_exit"]
             and re.search(r"\(P\s*" + str(pid) + r",[^\n]*eglSwapBuffers finished\.", log),
             "candidate HELD_OUT render and exit not proved")
