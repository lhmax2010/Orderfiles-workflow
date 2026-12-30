"""Persistent recovery interlock and explicit same-board restoration."""
import os
from pathlib import Path

from collect import check_device_restoration, device_lock
from device_hooks import archive_receipt
from device_sdb import check_rpm_package_scope
from measurement_gate import stock_state
from provenance import artifact, descriptor, digest, need, read, write

COLLECTION = {"train", "deploy-device-release"}
RELEASE_RECOVERY_KEYS = ("stock_rpms", "training_rpms", "route", "targets", "hooks")


def record(path, value):
    write(path, value)
    for item in (path, path.parent):
        fd = os.open(item, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def pinned_inputs(pending, root):
    binding = pending.get("binding")
    need(isinstance(binding, dict) and set(binding) == {"original_plan", "stock", "rollback", "backup", "inventory"},
         "recovery has no sealed admission and rollback inputs")
    need(binding["original_plan"] == pending["plan"], "original recovery plan reference differs")
    original_path = artifact(root, pending["plan"]) if pending["plan"] else None
    original = read(original_path) if original_path else None
    before = stock_state(root, binding["stock"])
    need(before["serial"] == pending["serial"], "archived stock identity does not match recovery")
    plan = read(artifact(root, binding["rollback"])) if binding["rollback"] else original
    backup = read(artifact(root, binding["backup"]))
    archive = artifact(root, backup["hooks"])
    hooks = before["hooks"]
    cache = backup.get("cache_hook")
    options = {"cache_hook": cache} if cache else {}
    present = [name for name in hooks["roots"].values() if name in hooks["entries"]]
    need(archive_receipt(archive.read_bytes(), hooks["roots"], present, **options) == hooks["entries"],
         "recovery hooks differ from the admitted stock")
    if pending["mode"] in COLLECTION:
        need(isinstance(plan, dict) and original is not None and binding["inventory"] is not None
             and plan["route"] == original["route"]
             and plan["stock_rpms"].keys() == original["stock_rpms"].keys()
             and all(descriptor(artifact(root, planned))["sha256"] ==
                     descriptor(artifact(original_path.parent, original["stock_rpms"][name]))["sha256"]
                     for name, planned in plan["stock_rpms"].items()),
             "derived recovery plan differs from approved route or stock RPMs")
        inventory = read(artifact(root, binding["inventory"]))
        names = set(plan["stock_rpms"])
        check_rpm_package_scope(plan["training_rpms"], plan["stock_rpms"], "recovery plan")
        check_rpm_package_scope(inventory, plan["stock_rpms"], "recovery")
        need(names <= before["packages"].keys()
             and all(isinstance(rows, list) and rows and len(set(rows)) == len(rows)
                     and all(isinstance(row, str) and row.startswith("/") and row.count("\t") == 2
                             for row in rows) for rows in inventory.values()),
             "pre-install package file inventory does not match the admitted package scope")
        for key in ("stock_rpms", "training_rpms"):
            for ref in plan[key].values():
                artifact(root, ref)
    else:
        need(plan is None and binding["inventory"] is None, "unexpected measurement recovery plan")
    return before, plan, backup


def check_terminal(pending, root, terminal, diagnostic_boot=None):
    before, _, _ = pinned_inputs(pending, root)
    after = stock_state(root, terminal)
    check_device_restoration(before, after)
    if pending["mode"] in COLLECTION:
        saved, restored = (read(artifact(root, ref)) for ref in (pending["binding"]["stock"], terminal))
        for key in ("aliases", "kernel", "config_dirs", "nevra_missing", "elf_differences"):
            need(saved.get(key) == restored.get(key), f"stock restoration differs in {key}")
    need(after["boot_id"] != diagnostic_boot, "restored stock requires a fresh reboot after diagnostic boot")
    return after


def verified_stock(pending, root, receipt):
    summary = read(artifact(root, receipt))
    need(summary.get("status") == "PASS" and summary.get("binding_sha256") == digest(pending.get("binding")),
         "stock status has no validated recovery receipt")
    if "inventory" in summary:
        inventory = read(artifact(root, summary["inventory"]))
        need(inventory["binding_sha256"] == summary["binding_sha256"]
             and inventory["boot_id"] == summary["diagnostic_boot"], "recovery inventory was from another run")
        before, _, _ = pinned_inputs(pending, root)
        check_inventory(inventory, before, summary["diagnostic_boot"])
    after = check_terminal(pending, root, summary["stock"], summary.get("diagnostic_boot"))
    need(after["boot_id"] == summary["stock_boot"], "stock boot differs from recovery receipt")
    return after


def run_guarded(state, locks, serial, mode, output, plan, run, *, derived=None, plan_pin=None):
    with device_lock(*locks, blocking=True) as leases:
        previous = read(state) if state.exists() else {}
        need(not previous or (previous["status"] == "STOCK" and previous["serial"] == serial
                              and previous["locks"] == leases),
             "unresolved recovery-held state; use v12 recover before starting another trial")
        if previous:
            try:
                verified_stock(previous, state.parent, previous["receipt"])
            except (OSError, KeyError, TypeError, ValueError) as error:
                record(state, {**previous, "status": "HELD", "reason": type(error).__name__, "message": str(error)})
                raise
        resolved_plan = descriptor(plan) if plan else None
        need(plan_pin is None or resolved_plan == plan_pin, "approved device plan changed before lock admission")
        need(not output.exists(), "device output directory already exists")
        pending = {"status": "ACTIVE", "serial": serial, "mode": mode, "locks": leases,
                   "run": str(output.absolute()), "plan": resolved_plan}
        record(state, pending)

        def bind(*, stock, backup, inventory=None, rollback=None):
            need("binding" not in pending, "recovery admission already sealed")
            if derived is not None:
                need(rollback and read(rollback) == derived, "derived recovery recipe differs from approved Release plan")
            else:
                need(rollback is None, "unexpected derived recovery recipe")
            binding = {"original_plan": pending["plan"], "stock": descriptor(stock),
                       "rollback": descriptor(rollback) if rollback else None, "backup": descriptor(backup),
                       "inventory": descriptor(inventory) if inventory else None}
            pinned_inputs({**pending, "binding": binding}, output)
            pending["binding"] = binding
            record(state, pending)

        def complete():
            markers = ("restoration-failed.json", "recovery-held.json")
            need(not any((output/name).exists() for name in markers), "device recovery remains held")
            terminal = descriptor(output/"restoration.json")
            if mode not in COLLECTION:
                summary = read(artifact(output, terminal))
                need(summary["status"] == "PASS", "stock restoration receipt failed")
                terminal = summary["verified_state"]
                need(summary["before_boot"] == stock_state(output, pending["binding"]["stock"])["boot_id"]
                     and summary["after_boot"] == stock_state(output, terminal)["boot_id"],
                     "measurement restoration belongs to another run")
            after = check_terminal(pending, output, terminal)
            receipt = output/"verified-restoration.json"
            record(receipt, {"status": "PASS", "binding_sha256": digest(pending["binding"]),
                             "stock": terminal, "stock_boot": after["boot_id"]})
            record(state, {**pending, "status": "STOCK", "receipt": descriptor(receipt)})

        try:
            result = run(bind)
        except BaseException as error:
            try:
                complete()
            except (OSError, KeyError, TypeError, ValueError) as restore:
                record(state, {**pending, "status": "HELD", "reason": type(error).__name__,
                               "message": str(error), "restoration_error": str(restore)})
            raise
        try:
            complete()
        except BaseException as error:
            record(state, {**pending, "status": "HELD", "reason": type(error).__name__, "message": str(error)})
            raise
        return result


def check_inventory(inventory, before, boot):
    packages = inventory.get("packages")
    need(inventory.get("boot_id") == boot and isinstance(packages, dict)
         and all(isinstance(name, str) and isinstance(nevra, str) and nevra.startswith(name + "-")
                 for name, nevra in packages.items())
         and all(packages.get(name) == version for name, version in before["packages"].items()),
         "recovery package inventory does not bind the admitted NEVRAs and diagnostic boot")


def recover(adapter_factory, state, locks, serial, output):
    with device_lock(*locks, blocking=True) as leases:
        pending = read(state)
        need(pending["status"] in ("ACTIVE", "HELD") and pending["locks"] == leases
             and pending["serial"] == serial, "no matching unresolved recovery for these board locks")
        run = Path(pending["run"])
        output.mkdir(exist_ok=False)
        try:
            before, plan, backup = pinned_inputs(pending, run)
            adapter = adapter_factory()
            initial = adapter.recovery_identity()
            need(initial["serial"] == serial and initial["image"] == before["image"], "recovery device identity differs")
            boot = adapter.recovery_reboot(initial, output)
            need(boot["serial"] == serial and boot["image"] == before["image"]
                 and boot["boot_id"] not in (initial["boot_id"], before["boot_id"]),
                 "recovery reboot did not admit the same board in a new boot")
            inventory = adapter.recovery_inventory(boot)
            check_inventory(inventory, before, boot["boot_id"])
            binding_hash = digest(pending["binding"])
            inventory_file = output/"package-inventory.json"
            record(inventory_file, {**inventory, "binding_sha256": binding_hash})
            stock = (read(artifact(run, pending["binding"]["stock"]))
                     if pending["mode"] in COLLECTION else before)
            after_ref = adapter.recovery_restore(plan, backup, run, stock, boot, output)
            after = check_terminal(pending, run, after_ref, boot["boot_id"])
            need(after["boot_id"] != initial["boot_id"], "stock recovery boot reused from initial recovery identity")
            receipt = output/"recovery-complete.json"
            record(receipt, {"status": "PASS", "binding_sha256": binding_hash, "initial": initial,
                             "diagnostic_boot": boot["boot_id"], "stock_boot": after["boot_id"],
                             "inventory": descriptor(inventory_file), "stock": after_ref})
            verified_stock(pending, run, descriptor(receipt))
            record(state, {**pending, "status": "STOCK", "receipt": descriptor(receipt)})
        except BaseException as error:
            failure = output/"recovery-failed.json"
            record(failure, {"status": "HELD", "type": type(error).__name__, "message": str(error)})
            record(state, {**pending, "status": "HELD", "failure": descriptor(failure)})
            raise
        return receipt
