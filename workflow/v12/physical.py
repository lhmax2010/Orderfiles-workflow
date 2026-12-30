"""Device-independent orchestration for headed training and two measurement designs."""

from contextlib import contextmanager
import re
import shlex
from statistics import median
import time

from boot_gate import BootRetryBudget
from collect import device_lock, device_round
from device_sdb import (DeviceIdentityError, DeviceTargetError, ProfileRootOffError, SdbMutationError,
                        check_mount, check_rpm_replacement, rpm_file_inventories)
from device_licenses import LicenseGateError
from display import audit_display
from metrics import mann_whitney
from measurement_gate import (approved_cold_service, approved_in_boot_rpms, arm_installation, arm_start,
                              check_service_restart,
                              check_unique_sample, verify_in_boot,
                              checked_sample, prepare, restore, stock_state, verify_display, verify_observation)
from provenance import artifact, descriptor, need, read, sha, write
from remount import RemountDisplayCollection, scan_remounts
from trial_budget import IN_BOOT_MISS_LIMIT, MissBudget

ABBA = tuple("AGGAAGGAAG")
MEASURES = ("idle_system_pss_kib", "system_pss_kib", "app_pss_kib", "cold_first_frame_ms", "hot_first_frame_ms")


class HeadedCollection(RemountDisplayCollection):
    def hook_backup_path(self, folder):
        return folder/"stock"/"hooks.tar"

    def recovery_identity(self):
        self.sdb.connect()
        return self.sdb.identity()

    def recovery_reboot(self, initial, folder):
        with self.sdb.elevated():
            return self.sdb.reboot(self.expected_mount(), expected_boot=initial["boot_id"],
                                   readiness_log=folder/"recovery-readiness.txt")

    def recovery_inventory(self, boot):
        need(self.sdb.identity()["boot_id"] == boot["boot_id"], "boot changed before recovery inventory")
        fmt = r"%{NAME}|%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n"
        rows = self.sdb.read(f"rpm -qa --qf {shlex.quote(fmt)}").splitlines()
        packages = dict(line.split("|", 1) for line in rows)
        need(len(packages) == len(rows), "ambiguous recovery RPM inventory")
        need(self.sdb.identity()["boot_id"] == boot["boot_id"], "boot changed during recovery inventory")
        return {"boot_id": boot["boot_id"], "packages": packages}

    def recovery_restore(self, plan, recovery_receipt, run, before, boot, folder):
        need(plan is not None, "missing verified training plan for stock recovery")
        self.paths(plan, recovery_receipt["directory"])
        if plan.get("release_recovery"):
            self.config = []
        self.helper = plan.get("entry_runtime_rpm")
        backup = artifact(run, recovery_receipt["hooks"])
        need(backup == self.hook_backup_path(run), "recovery hook archive path changed")
        self.training_boot = boot["boot_id"]
        with self.read_window(folder, "verify recovery RPMs", expected_boot=self.training_boot):
            for name, ref in plan["stock_rpms"].items():
                local = artifact(run, ref)
                need(self.sdb.file_hash(self.base + f"/stock-{name}.rpm") == sha(local),
                     "staged stock RPM differs from the approved plan")
        device_before = {key: value for key, value in before.items() if key != "aliases"}
        after = self.restore_and_verify(plan, device_before, run)
        if "aliases" in before:
            need(all(self.sdb.read("readlink -e -- " + shlex.quote(path)) == target
                     for path, target in before["aliases"].items()), "restored ELF alias differs")
            after = {**after, "aliases": before["aliases"]}
        path = folder/"stock-restored.json"
        write(path, after)
        return descriptor(path)

    def admit_and_backup(self, plan, folder, *, release=False):
        self.sdb.connect()
        initial = self.sdb.identity()
        need(initial["uid"] == 5001, "stock device must start in the SDK account")
        check_mount(initial, self.expected_mount())
        boot = initial["boot_id"]
        if self.expected_stock_boot is not None:
            need(boot == self.expected_stock_boot, "unexpected stock boot")
        with self.read_window(folder, "stock remount audit", expected_boot=boot):
            need(not scan_remounts(self.sdb, folder, "admission", boot), "initial stock boot contains remount records")
        self.display = audit_display(self, folder, "admission", boot, self.display)
        self.expected_stock_boot = boot
        return super().admit_and_backup(plan, folder, release=release)


def train(transport, plan, folder, locks, *, bind_recovery=None):
    """Run the existing recovery transaction under both configured board locks."""
    need(isinstance(transport, HeadedCollection), "use a headed device Collection")
    with device_lock(*locks, blocking=True):
        return device_round(transport, plan, folder, bind_recovery=bind_recovery)


def summarize_boots(boots):
    need(tuple(row["arm"] for row in boots) == ABBA and len({b["boot_id"] for b in boots}) == len(ABBA),
         "boot inference requires the complete ABBA schedule with distinct boot IDs")
    result = {"groups": {}, "comparisons": {}}
    for key in MEASURES:
        a, g = ([row[key] for row in boots if row["arm"] == arm] for arm in ("A", "G"))
        result["groups"][key] = {arm: {"n": len(vals), "median": median(vals), "min": min(vals), "max": max(vals)}
                                 for arm, vals in (("A", a), ("G", g))}
        tests = {}
        for label, left, right in (("G_vs_A", g, a), ("A_late_vs_early", a[2:], a[:2])):
            u, p = mann_whitney(left, right)
            tests[label] = {"U": u, "p": p, "median_delta": median(left) - median(right),
                            "n_left": len(left), "n_right": len(right)}
        result["comparisons"][key] = tests
    return result


@contextmanager
def admitted_measurement(adapter, output, locks):
    with device_lock(*locks, blocking=True):
        stock = stock_state(output, adapter.admit(output))
        counts = dict.fromkeys(stock["apps"], 1)
        write(output/"recovery-stock.json", {**stock, "resident_app_pid_counts": counts})
        lifecycle = {"stock": stock, "prepared": None}
        primary = None
        try:
            yield lifecycle
        except BaseException as error:
            primary = error
            write(output/"failure.json", {"type": type(error).__name__, "message": str(error)})
            raise
        finally:
            if isinstance(primary, (DeviceIdentityError, ProfileRootOffError, SdbMutationError, LicenseGateError)):
                write(output/"recovery-held.json", {"reason": type(primary).__name__})
            else:
                try:
                    if "before_restore" in lifecycle:
                        lifecycle["before_restore"]()
                    restore(output, adapter.restore(output), stock, lifecycle["prepared"])
                except BaseException as restore_error:
                    write(output/"restoration-failed.json", {"type": type(restore_error).__name__,
                                                             "message": str(restore_error)})
                    if primary is None:
                        raise


def prepare_measurement(adapter, output, stock, bind_recovery):
    receipt = adapter.prepare(output)
    result = prepare(output, stock, receipt)
    write(output/"hook-preparation.json", receipt)
    if bind_recovery:
        backup = output/"measurement-recovery-hooks.json"
        write(backup, {"hooks": descriptor(artifact(output, receipt["stock_archive"])),
                       "cache_hook": receipt["cache_hook"]})
        bind_recovery(stock=output/"recovery-stock.json", backup=backup)
    return result


def run_abba(adapter, output, locks, *, settle=120, sleep=time.sleep, display_mode="1920x1080",
             bind_recovery=None):
    """Run an admitted A/G adapter; its install, boot and restore methods must prove state."""
    need(0 <= settle <= 1800, "invalid settling window")
    boots, misses, retry_rows = [], [], {}
    display = None
    retry = BootRetryBudget(maximum=3)
    budget = MissBudget(total=4)
    output.mkdir(exist_ok=False)
    write(output/"procedure.json", {"sequence": ABBA, "samples_per_cache": 3, "settle_seconds": settle,
                                    "refills_per_slot": 1, "misses_per_arm": budget.per_arm,
                                    "misses_total": budget.total, "reboot_retries_total": retry.maximum})

    def record_retry(row):
        retry_rows[row["diagnostics"]] = {"slot": slot, **row}
        write(output/"boot-retries.json", list(retry_rows.values()))

    with admitted_measurement(adapter, output, locks) as lifecycle:
        lifecycle["prepared"] = prepare_measurement(adapter, output, lifecycle["stock"], bind_recovery)
        for slot, arm in enumerate(ABBA, 1):
            folder = output/f"boot-{slot:02d}-{arm}"
            folder.mkdir()
            install = slot == 1 or ABBA[slot - 2] != arm
            if install:
                adapter.install(arm, folder)
            boot_id = retry.boot(arm, lambda again: adapter.boot(arm, folder, again),
                                 lambda err, again: adapter.inspect_boot(arm, folder, err, again), record_retry)
            need(boot_id not in {row["boot_id"] for row in boots}, "boot ID reused across slots")
            display = verify_display(folder, adapter.display(boot_id, folder), boot_id, display_mode, display)
            sleep(settle)
            idle = adapter.idle(folder, boot_id)
            rows = []
            for cache in ("cold", "hot"):
                for index in range(1, 4):
                    def refill(again):
                        result = adapter.sample(boot_id, cache, index, folder, again)
                        sample = checked_sample(result, boot_id, folder, cache, index, again)
                        return {**sample, "cache": cache, "index": index, "refill": again}

                    def record_miss(error, again):
                        misses.append({"slot": slot, "arm": arm, "cache": cache, "index": index,
                                       "refill": again, "reason": error.reason, "delay_ms": error.delay_ms})
                        write(output/"missed.json", misses)
                        adapter.exit_missed(boot_id, error)

                    rows.append(budget.measure(arm, refill, record_miss))
                    write(folder/"trials.json", rows)
            verify_observation(folder, adapter.verify(boot_id, folder), lifecycle["prepared"][0], boot_id)
            row = {"arm": arm, "boot_id": boot_id, "action": "INSTALL" if install else "REBOOT",
                   "idle_system_pss_kib": idle,
                   **{k: median(r[k] for r in rows) for k in ("system_pss_kib", "app_pss_kib")},
                   **{f"{c}_first_frame_ms": median(r["latency_ms"] for r in rows if r["cache"] == c)
                      for c in ("cold", "hot")}}
            boots.append(row)
            write(output/"boots.json", boots)
    summary = summarize_boots(boots)
    write(output/"summary.json", summary)
    return summary


def process_stat(text):
    pid, separator, _ = text.partition(" ")
    tail = text.rsplit(")", 1)[-1].split()
    need(separator and pid.isdecimal() and len(tail) > 19 and tail[19].isdecimal(), "invalid process stat")
    return int(pid), tail[0], int(tail[19])


def restart_service(sdb, unit, comm, boot_id, *, now=time.monotonic, sleep=time.sleep):
    """Prove a new, healthy process of an explicitly selected active service."""
    need(re.fullmatch(r"[A-Za-z0-9_.@-]+\.service", unit) and re.fullmatch(r"[A-Za-z0-9_-]{1,15}", comm),
         "invalid configured service or process")
    query = f"systemctl --no-pager show {shlex.quote(unit)} -p ActiveState -p SubState -p MainPID"

    def observe():
        return dict(line.split("=", 1) for line in sdb.read(query).splitlines() if "=" in line)

    def process(pid):
        return sdb.read(f"pgrep -x {shlex.quote(comm)} || :") == str(pid)

    need(sdb.identity()["boot_id"] == boot_id, "service boot changed")
    before = observe()
    old = int(before["MainPID"])
    need(before["ActiveState"] == "active" and old > 0 and process(old), "service is not active before restart")
    _, _, ticks = process_stat(sdb.read(f"cat /proc/{old}/stat"))
    start = now()
    sdb.shell(f"systemctl --no-pager restart {shlex.quote(unit)}", timeout=75)
    deadline = now() + 30
    while now() < deadline:
        after = observe()
        if after["ActiveState"] == "failed":
            break
        pid = int(after["MainPID"])
        if after["ActiveState"] == "active" and after["SubState"] == "running" and pid > 0 and pid != old and process(pid):
            actual, state, latest = process_stat(sdb.read(f"cat /proc/{pid}/stat"))
            if actual == pid and state not in ("Z", "X") and latest > ticks:
                need(sdb.identity()["boot_id"] == boot_id, "service boot changed after restart")
                return {"unit": unit, "boot_id": boot_id, "before": {"pid": old, "start_ticks": ticks},
                        "after": {"pid": pid, "start_ticks": latest}, "ready_ms": (now()-start)*1000}
        sleep(min(1, max(0, deadline - now())))
    raise DeviceTargetError("service process did not return active and ready")


def check_measurement_rpm_replacement(adapter, arm, folder, expected_rpms):
    reader = getattr(adapter, "rpm_file_inventory", None)
    inventories = (reader(arm) if reader is not None
                   else rpm_file_inventories(adapter.sdb, adapter.rpms["stock"], adapter.rpms[arm], arm=arm))
    check_rpm_replacement(inventories, expected_rpms, arm)
    path = folder/"rpm-replacement-inventory.json"
    write(path, inventories)
    return descriptor(path)


def run_in_boot(adapter, output, locks, arms, *, trials=20, smoke=False, bind_recovery=None):
    """Collect matched cold and hot results after verified in-boot service restarts."""
    need(type(trials) is int and trials > 0 and bool(arms) and len(arms) == len(set(arms)),
         "in-boot measurement requires distinct arms and a positive trial count")
    need(not smoke or len(arms) == len(set(arms)) == 2, "smoke requires exactly two distinct arms")
    schedule = {"cold": 1, "hot": 2} if smoke else {"cold": trials, "hot": trials}
    output.mkdir(exist_ok=False)
    plans = {}
    for arm in arms:
        try:
            plans[arm] = adapter.arm_plan(arm)
        except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
            raise ValueError(f"{arm}: arm_plan must be available before device admission: {error}") from error
    expected_rpms = approved_in_boot_rpms(output, plans)
    rows, misses, arms_evidence = [], [], []
    boot_ids, sample_ids = set(), set()
    budget = MissBudget(total=IN_BOOT_MISS_LIMIT)
    with admitted_measurement(adapter, output, locks) as lifecycle:
        lifecycle["before_restore"] = lambda: check_measurement_rpm_replacement(adapter, "stock", output, expected_rpms)
        stock = lifecycle["stock"]
        previous = stock["boot_id"]
        lifecycle["prepared"] = prepare_measurement(adapter, output, stock, bind_recovery)
        for arm in arms:
            folder = output / arm
            folder.mkdir()
            plan = plans[arm]
            service = approved_cold_service(folder, plan)
            inventory = check_measurement_rpm_replacement(adapter, arm, folder, expected_rpms)
            need(adapter.unit == service, "adapter restart service differs from the approved arm plan")
            install_ref = adapter.install(arm, folder)
            install = arm_installation(folder, install_ref, plan, arm, stock["serial"], stock["image"], previous)
            boot_ref = adapter.boot(arm, folder, False)
            boot = arm_start(folder, boot_ref, install_ref, install, boot_ids)
            boot_ids.add(boot)
            previous = boot
            arm_rows = []
            for cache, count in schedule.items():
                for slot in range(1, count+1):
                    def refill(again):
                        proof = None
                        if cache == "cold":
                            if smoke:
                                with adapter.service_window(folder, boot):
                                    proof = restart_service(adapter.sdb, adapter.unit, adapter.comm, boot)
                            else:
                                proof = restart_service(adapter.sdb, adapter.unit, adapter.comm, boot)
                        check_service_restart(proof, cache, boot, service)
                        result = checked_sample(adapter.sample(boot, cache, slot, folder, again),
                                                boot, folder, cache, slot, again)
                        return {**result, "arm": arm, "cache": cache, "slot": slot,
                                "service_restart": proof, "refill": again}

                    def record_miss(error, again):
                        misses.append({"arm": arm, "boot_id": boot, "cache": cache, "slot": slot, "refill": again,
                                       "reason": error.reason, "delay_ms": error.delay_ms})
                        write(output/"missed.json", misses)
                        adapter.exit_missed(boot, error)

                    sample = budget.measure(arm, refill, record_miss)
                    check_unique_sample(sample, sample_ids)
                    arm_rows.append(sample)
                    rows.append(sample)
                    write(folder/"trials.json", arm_rows)
                    write(output/"trials.json", rows)
            observed = adapter.verify(boot, folder)
            verify_observation(folder, observed, lifecycle["prepared"][0], boot)
            arms_evidence.append({"arm": arm, "plan": plan, "installation": install_ref, "boot": boot_ref,
                                  "rpm_replacement": inventory,
                                  "hook_observation": observed, "trials": descriptor(folder/"trials.json")})
    restoration = read(output/"restoration.json")
    write(output/"missed.json", misses)
    write(output/"in-boot-evidence.json", {
        "schema": "orderfile-in-boot-v1", "admission": descriptor(output/"recovery-stock.json"),
        "stock_after": restoration["verified_state"], "arms": arms_evidence,
        "preparation": descriptor(output/"hook-preparation.json"), "missed": descriptor(output/"missed.json"),
        "stock_rpm_replacement": descriptor(output/"rpm-replacement-inventory.json"),
        **({"smoke": schedule} if smoke else {"trials_per_cache": trials}),
    })
    verify_in_boot(output)
    return rows
