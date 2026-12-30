"""Device transaction for an independently verified Release and its held-out workload."""

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import json
import re
import shlex
import time

from boot_gate import BootRetryBudget, CANDIDATE_ARM, diagnose
from build import installed_path
from collect import capture_snapshot, check_capture_ref, check_capture_restoration_boot, check_device_restoration
from device_hooks import HOOKS, SHADER, archive_receipt
from device_release import SCHEMA, check_candidate_identity
from device_sdb import DeviceBootGateError, DeviceIdentityError, DeviceUnexpectedBoot, check_mount
from display import audit_display
from profile import load
from provenance import artifact, artifact_path, descriptor, digest, need, read, sha, write
from remount import scan_remounts
from stages import check_device_run, device_validation_inputs, validate_native
from warm_cache import restore_warm_hooks, verify_warm_hooks, warm_manifest


def inputs(root, refs):
    return {key: read(artifact(root, refs[key])) for key in ("site", "baseline", "generated", "release")}


GROUP_ROLES = ("profile", "site", "baseline", "generated", "release", "native")


def check_deployment_group(approved, actual):
    """Match each deployed member and its proof to the approved input bytes."""
    def member(refs):
        return tuple(refs[role]["sha256"] for role in GROUP_ROLES)
    planned = [member(refs) for refs in approved]
    deployed = [member(refs) for refs in actual]
    need(planned and len(set(planned)) == len(planned) and sorted(planned) == sorted(deployed),
         "candidate deployment group differs from the approved plan")


def native_release(plan, output):
    """Bind actual native order, ABI and layout before deployment is authorized."""
    root = plan.parent
    refs = read(plan)
    profile = load(artifact(root, refs["profile"]))
    data = inputs(root, refs)
    output.mkdir(exist_ok=False)
    targets = validate_native(profile, data["site"], data["baseline"], data["generated"], data["release"], output)
    receipt = {"status": "PASS", "targets": targets,
               "inputs": device_validation_inputs(profile, data["baseline"], data["generated"], data["release"])}
    write(output/"native.json", receipt)
    return receipt


def deployment_plan(plan_path, stock):
    root = plan_path.parent
    plan = read(plan_path)
    packages, targets, oracle, workload, bundle = {}, {}, None, None, []
    accepted_captures = set()
    for refs in plan["groups"]:
        profile = load(artifact(root, refs["profile"]))
        data = inputs(root, refs)
        release = data["release"]
        training, collected = (read(artifact(root, refs[key])) for key in ("training", "collected"))
        check_device_run(plan["route"], training, collected, data["generated"], release)
        capture = check_capture_ref(collected, plan["capture_sha256"])
        path = artifact_path(root/capture["path"])
        if path not in accepted_captures:
            snapshot, raw = capture_snapshot(path, capture["sha256"])
            restored = read(artifact(Path(snapshot["path"]).parent, raw["restoration"]))
            check_capture_restoration_boot(plan["boot_id"], restored)
            need(raw["route"] == raw["capture"]["route"] == plan["route"],
                 "fixed capture route differs from deployment")
            accepted_captures.add(path)
        native = read(artifact(root, refs["native"]))
        expected = device_validation_inputs(profile, data["baseline"], data["generated"], release)
        need(profile["collection"] == "device-sdb" and profile["architecture"] == "armv7l"
             and native["status"] == "PASS" and native["inputs"] == expected
             and native["targets"].keys() == release["links"].keys(), "candidate native proof differs")
        bundle.append({key: descriptor(artifact(root, refs[key])) for key in GROUP_ROLES})
        scene = profile["workloads"]["HELD_OUT"]
        golden = data["baseline"]["oracle"]["HELD_OUT"]["stdout_sha256"]
        need((workload is None or scene == workload) and (oracle is None or oracle == golden),
             "candidate packages have different HELD_OUT oracles or workload")
        workload, oracle = scene, golden
        need(not (release["rpms"].keys() & packages.keys()), "duplicate candidate RPM")
        packages.update({key: descriptor(artifact(root, ref)) for key, ref in release["rpms"].items()})
        for name, link in release["links"].items():
            need(name not in targets, "duplicate candidate target")
            path = installed_path(profile, data["site"], name)
            actual = artifact(root, link["packaged_elf"])
            targets[name] = {"path": path, "training_sha256": sha(actual), "link": True,
                             "build_id": link["deployment"]["packaged_build_id"]}
    need(packages and targets and targets.keys() == set(plan["aliases"]), "candidate file scope differs")
    paths = {entry["path"]: plan["aliases"][name] for name, entry in targets.items()}
    need(len(paths) == len(set(paths.values())) == len(stock["elf"]) and set(paths.values()) == stock["elf"].keys(),
         "candidate paths do not cover stock ELF")
    for logical, actual in paths.items():
        source, target = Path(logical), Path(actual)
        need(source.parent == target.parent and (source == target or target.name.startswith(source.name + ".")),
             "candidate alias does not bind a stock ELF")
    stock_rpms = {name: descriptor(artifact(root, ref)) for name, ref in plan["stock_rpms"].items()}
    need(stock_rpms.keys() == packages.keys(), "candidate rollback RPM scope differs")
    argv = workload["argv"]
    need(argv[:2] == ["/usr/bin/app_launcher", "-s"] and len(argv) > 2 and not workload["inputs"]
         and all(re.fullmatch(r"[A-Za-z0-9_.-]+", app) for app in argv[2:]), "unsupported candidate app workload")
    warm_ref = descriptor(artifact(root, plan["warm_hooks"]))
    warm = read(Path(warm_ref["path"]))
    archive = artifact(root, plan["warm_archive"])
    additional = warm_manifest(stock["hooks"], warm)
    present = [name for name in warm["roots"].values() if name in warm["entries"]]
    need(additional and archive_receipt(archive.read_bytes(), warm["roots"], present) == warm["entries"],
         "candidate warmup archive does not bind audited hook entries")
    check_deployment_group(plan["groups"], bundle)
    return {**plan, "approved_plan": descriptor(plan_path), "group": bundle, "warm_hooks": warm_ref,
            "baseline_verified": True, "targets": targets, "hooks": list(HOOKS),
            "stock_rpms": stock_rpms, "training_rpms": packages, "paths": paths, "workload": workload,
            "oracle": oracle, "warm": {"hooks": warm, "files": additional, "archive": archive,
                                      "archive_sha256": sha(archive), "cache_hook": SHADER}}


@contextmanager
def audit_admin(board, folder):
    original = board.root
    pending = None

    def root(enabled):
        nonlocal pending
        if enabled and pending is None:
            pending = {"started": datetime.now(timezone.utc).isoformat(), "uid_before": board.identity()["uid"]}
        original(enabled)
        if not enabled and pending is not None:
            after = board.identity()
            need(after["uid"] == 5001, "Release root window did not close")
            pending.update(finished=datetime.now(timezone.utc).isoformat(), uid_after=after["uid"])
            with (folder/"admin-root-windows.jsonl").open("a") as stream:
                stream.write(json.dumps(pending) + "\n")
            pending = None
    board.root = root
    try:
        yield
    finally:
        board.root = original


def capture_candidate(transport, deploy, output, *, bind_recovery=None):
    board = transport.sdb
    output.mkdir(exist_ok=False)
    board.retry_log = output/"sdb-retries.jsonl"
    transport.expected_stock_boot = deploy["boot_id"]
    transport.display = deploy["display_baseline"]
    attempts = {}
    budget = BootRetryBudget(maximum=deploy["remaining_boot_retries"])
    write(output/"procedure.json", {"launch_command": deploy["workload"]["argv"][:2], "reboot_retries": budget.maximum})

    def alias_witness():
        for logical, actual in deploy["paths"].items():
            need(board.read("readlink -e -- " + shlex.quote(logical)) == actual, "installed ELF alias differs")

    stock_reader = transport.stock_reader

    def read_stock(device):
        state = stock_reader(device)
        if state["boot_id"] == deploy["boot_id"] and not (output/"admission-stock-observed.json").exists():
            write(output/"admission-stock-observed.json", state)
        alias_witness()
        return state

    transport.stock_reader = read_stock
    with audit_admin(board, output):
        before = transport.admit_and_backup(deploy, output, release=True)
        canonical = {name: deploy["paths"][row["path"]] for name, row in deploy["targets"].items()}
        targets = {name: {**row, "path": canonical[name]} for name, row in deploy["targets"].items()}
        # Release does not create profiling configuration, a recorder, or a writable profile directory.
        transport.targets = targets
        transport.config = []
        before["config_dirs"] = []
        transport.env = []
        transport.training_boot = before["boot_id"]

        before_path = output/"stock-before.json"
        write(before_path, {**before, "aliases": deploy["paths"]})
        from recovery import RELEASE_RECOVERY_KEYS
        rollback = output/"recovery-plan.json"
        write(rollback, {**{key: deploy[key] for key in RELEASE_RECOVERY_KEYS}, "release_recovery": True})
        if bind_recovery:
            bind_recovery(stock=before_path, backup=output/"device-recovery.json",
                          inventory=output/"rpm-file-inventory.json", rollback=rollback)

        def candidate_state(boot, hooks=True):
            observed = transport.stock_reader(board)
            need(boot == observed["boot_id"] and observed["uid"] == 5001, "candidate boot identity differs")
            check_mount(observed, transport.expected_mount())
            check_candidate_identity(before, observed)
            for name in ("packages", "rpm_verify"):
                need(observed[name] == before[name], "candidate differs in " + name)
            expected = {row["path"]: [row["training_sha256"], before["elf"][row["path"]][1]]
                        for row in targets.values()}
            need(observed["elf"] == expected and sorted(observed["apps"]) == sorted(before["apps"]),
                 "candidate installed SHA256, SMACK or resident apps differ")
            alias_witness()
            if hooks:
                verify_warm_hooks(deploy["warm"]["hooks"], observed["hooks"])
            return observed

        def reboot(retry):
            lane = output/"retry" if retry else output
            lane.mkdir(exist_ok=True)
            try:
                board.root(True)
                state = transport.reboot(lane, "instrumented", transport.training_boot)
            except DeviceBootGateError as error:
                transport.training_boot = error.state["boot_id"]
                raise
            transport.training_boot = state["boot_id"]
            observed = candidate_state(state["boot_id"])
            check_candidate_identity(before, observed, state)
            observed.update(privilege_checker=state["privilege_checker"], failed_unit_policy=state["failed_unit_policy"])
            write(output/"candidate.json", {**observed, "aliases": deploy["paths"]})
            return lane

        def inspect(error, retry):
            lane = output/("retry-diagnosis" if retry else "diagnosis")
            units, checks = diagnose(transport, lane, error, deploy, candidate_state)
            return {"failed_units": units, "checks": checks, "diagnostics": str(lane)}

        def save(row):
            attempts[row["diagnostics"]] = row
            write(output/"boot-retries.json", list(attempts.values()))

        warm = deploy["warm"]
        warm["device"] = transport.base + "/hooks-warm.tar"
        launched = []
        failure = None
        try:
            alias_witness()
            boot = before["boot_id"]
            with board.elevated():
                for role, rpms in (("stock", deploy["stock_rpms"]), ("training", deploy["training_rpms"])):
                    for name, ref in rpms.items():
                        need(board.file_hash(transport.base + f"/{role}-{name}.rpm") == ref["sha256"],
                             "staged Release or stock RPM bytes differ")
                board.put(warm["archive"], warm["device"])
                paths = " ".join(transport.base + f"/training-{name}.rpm" for name in transport.rpm_names)
                transport.install_rpms(transport.write_prefix(), paths, output, "release", boot)
                restore_warm_hooks(board, warm, output, "release", boot)
                scan_remounts(board, output, "release-before-reboot", boot, witnessed=transport.remounts.get(boot, []))
            lane = budget.boot(CANDIDATE_ARM, reboot, inspect, save)
            for index, app in enumerate(deploy["workload"]["argv"][2:] * deploy["workload"]["repetitions"], 1):
                boot = transport.training_boot
                audit_display(transport, output, f"before-held-out-{index}", boot, transport.display)
                with transport.read_window(output, f"HELD_OUT launch {index} remount audit", expected_boot=boot):
                    scan_remounts(board, output, f"before-held-out-{index}", boot)
                launched.append(app)
                row = transport.observe(app, output, launch=True)
                row.update(render_log=row["frame_log"], exit_observed=row["normal_exit"])
                write(output/f"held-out-{len(launched)}.json", row)
            boot = transport.training_boot
            audit_display(transport, output, "after-held-out", boot, transport.display)
            with transport.read_window(output, "post-HELD_OUT remount audit", expected_boot=boot):
                scan_remounts(board, output, "after-held-out", boot)
            candidate_state(boot)
            rows = [read(output/f"held-out-{idx}.json") for idx in range(1, len(launched)+1)]
            oracle = digest(sorted(row["app_id"] for row in rows))
            need(oracle == deploy["oracle"], "HELD_OUT output differs from stock oracle")
            write(output/"held-out.json", {"scene": "HELD_OUT", "boot_id": boot, "launches": rows,
                                          "stdout_sha256": oracle, "workload_sha256": digest(deploy["workload"])})
        except BaseException as error:
            failure = error
            write(output/"failure.json", {"type": type(error).__name__, "message": str(error)})
            raise
        finally:
            try:
                if board._identity_error is None:
                    state = board.identity()
                    if state["boot_id"] != transport.training_boot:
                        raise DeviceUnexpectedBoot("unexpected boot before Release recovery")
                    running = board.read("app_launcher -S")
                    for app in sorted(set(launched)):
                        active = re.search(rf"(?m)^\s*{re.escape(app)} \((\d+)\)\s*$", running)
                        if active:
                            board.shell("app_launcher -t " + shlex.quote(app))
                            transport.verify_workload_exit(output, app, int(active[1]), time.monotonic())
                    restored = transport.restore_and_verify(deploy, before, output)
                    check_device_restoration(before, restored)
                    alias_witness()
                    write(output/"restoration.json", {**restored, "aliases": deploy["paths"],
                          "resident_app_pid_counts": dict.fromkeys(restored["apps"], 1)})
                else:
                    write(output/"recovery-held.json", {"reason": "unconfirmed board identity"})
            except Exception as error:
                write(output/"restoration-failed.json", {"type": type(error).__name__, "message": str(error)})
                if failure is None:
                    raise
    need(not transport.unexpected_remount and not transport.unexpected_boot,
         "unexpected remount or boot invalidated the candidate observation")
    group = output/"deployment-group.json"
    write(group, deploy["group"])
    retry_records = output/"boot-retries.json"
    rows = list(attempts.values())
    budget.verify(budget.used, rows, arm=CANDIDATE_ARM)
    write(retry_records, rows)
    return {"schema": SCHEMA, "route": deploy["route"], "stock_before": descriptor(before_path),
            "stock_after": descriptor(output/"restoration.json"), "candidate": descriptor(output/"candidate.json"),
            "readiness": descriptor(lane/"instrumented-readiness.json"),
            "display": descriptor(lane/"instrumented-display.json"), "remount": descriptor(lane/"instrumented-remounts.json"),
            "held_out": descriptor(output/"held-out.json"), "warm_hooks": deploy["warm_hooks"],
            "warm_archive": descriptor(warm["archive"]), "aliases": deploy["paths"], "reboot_retries": budget.used,
            "group": descriptor(group), "retry_records": descriptor(retry_records),
            "rpm_inventory": descriptor(output/"rpm-file-inventory.json"),
            **({"approved_plan": deploy["approved_plan"]} if "approved_plan" in deploy else {}),
            "rpm_sha256": {name: ref["sha256"] for name, ref in deploy["training_rpms"].items()},
            "targets": {name: {"path": row["path"], "sha256": row["training_sha256"], "build_id": row["build_id"]}
                        for name, row in deploy["targets"].items()}}


def report_release(plan, receipt, output):
    from cli import stage_action
    from device_release import verify_device_release
    from stages import device_report_inputs, require_page_coverage, validate

    refs = read(plan)
    profile_path = artifact(plan.parent, refs["profile"])
    profile = load(profile_path)
    data = inputs(plan.parent, refs)
    route = read(receipt)["route"]
    need(refs.get("route") == route, "report route is missing or differs from candidate deployment")
    training, collected = (artifact(plan.parent, refs[key]) for key in ("training", "collected"))
    train_data, collect_data = read(training), read(collected)
    expected = device_report_inputs(profile, data["baseline"], data["generated"], data["release"],
                                    route, train_data, collect_data)
    site = data["site"]
    site["device_release_receipts"] = {route: descriptor(receipt)}
    output.mkdir(exist_ok=False)
    if "validation" in refs:
        validated = read(artifact(plan.parent, refs["validation"]))
        need(validated["status"] == validated["native_status"] == "PASS" and validated["inputs"] == expected
             and validated["targets"].keys() == data["release"]["links"].keys()
             and validated["device_oracle"] == verify_device_release(
                 profile, site, data["baseline"], data["release"], receipt),
             "retained device validation differs from the current report inputs")
    else:
        validation_out = output/"validate"
        validation_out.mkdir()
        validated = validate(profile, site, data["baseline"], data["generated"], data["release"], validation_out,
                             route=route, training=train_data, collected=collect_data)
    validation = output/"validation.json"
    write(validation, validated)
    report_out = output/"report"
    report_out.mkdir()
    result = stage_action("report", profile, site, route, report_out, {
        "baseline": (data["baseline"], None), "generate": (data["generated"], None),
        "release": (data["release"], None),
        "train": (train_data, training), "collect": (collect_data, collected), "validate": (validated, validation),
    })
    report = output/"report.json"
    write(report, result)
    require_page_coverage(result, validated["targets"])
    write(output/"site.json", site)
    write(output/"sign-plan.json", {**{key: descriptor(artifact(plan.parent, refs[key]))
                                     for key in ("profile", "baseline", "generated", "release")},
                                  "route": route, "training": descriptor(training), "collected": descriptor(collected),
                                  "site": descriptor(output/"site.json"), "validation": descriptor(validation),
                                  "report": descriptor(report)})
    return result
