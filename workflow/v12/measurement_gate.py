"""Required physical measurement receipts, independent of the site adapter."""

import math
import re

from collect import check_device_restoration
from display import display_gate
from device_hooks import CACHE, POLICY, archive_receipt
from device_sdb import check_rpm_package_scope, check_rpm_replacement
from privilege_boot import admitted
from provenance import artifact, need, read, write
from sample_timer import check_sample_window
from trial_budget import IN_BOOT_MISS_LIMIT, MissBudget
from warm_cache import verify_stock_hooks, verify_warm_hooks, warm_manifest

REQUIRED_STOCK = {"serial", "image", "boot_id", "uid", "root_mount", "root_mount_line", "hooks", "elf", "packages",
                  "rpm_verify", "apps", "failed_units", "privilege_checker", "failed_unit_policy"}


def document(folder, receipt, what):
    need(isinstance(receipt, dict) and {"path", "sha256"} <= receipt.keys(), f"missing {what} receipt")
    return read(artifact(folder, receipt))


def stock_state(folder, ref):
    state = document(folder, ref, "stock state")
    need(REQUIRED_STOCK <= state.keys() and state["uid"] == 5001 and state["root_mount"] == "ro"
         and all(state[k] for k in ("serial", "image", "boot_id", "elf", "packages", "rpm_verify")),
         "incomplete stock verification")
    proof = state["privilege_checker"]
    need(proof["boot_id"] == state["boot_id"] and proof["failed_units"] == state["failed_units"]
         and admitted(proof) == proof["status"] == state["failed_unit_policy"], "stock boot proof differs")
    apps = state["apps"]
    counts = ({app: len(pids) for app, pids in apps.items()} if isinstance(apps, dict)
              else state.get("resident_app_pid_counts"))
    need(isinstance(counts, dict) and counts.keys() == set(apps) and bool(counts)
         and all(count == 1 for count in counts.values()), "resident application check is incomplete")
    return {k: sorted(apps) if k == "apps" else state[k] for k in REQUIRED_STOCK}


def prepare(folder, stock, receipt):
    need(isinstance(receipt, dict), "missing hook preparation receipt")
    warm = document(folder, receipt.get("warm_hooks"), "prewarmed hooks")
    cache = receipt.get("cache_hook")
    roots = stock["hooks"]["roots"]
    need(cache in roots and cache not in (POLICY, CACHE), "unapproved prewarm cache scope")
    manifest = warm_manifest(stock["hooks"], warm, cache_hook=cache, suffix=receipt.get("suffix"))
    need(receipt.get("manifest") == manifest, "prewarm manifest differs")
    for key, hooks in (("stock_archive", stock["hooks"]), ("warm_archive", warm)):
        archive = artifact(folder, receipt[key])
        present = [name for name in hooks["roots"].values() if name in hooks["entries"]]
        entries = archive_receipt(archive.read_bytes(), hooks["roots"], present, cache_hook=cache)
        need(entries == hooks["entries"], f"{key} differs from approved hook snapshot")
    return warm, manifest


def verify_observation(folder, observed_ref, expected, boot):
    observed = document(folder, observed_ref, "boot hook verification")
    need(observed["boot_id"] == boot, "hook verification belongs to another boot")
    verify_warm_hooks(expected, observed["hooks"])


def verify_display(folder, ref, boot, mode, expected):
    observed = document(folder, ref, "active display")
    need(observed["boot_id"] == boot, "display receipt belongs to another boot")
    status = display_gate(observed, expected, required_mode=mode)
    write(folder/"display-gate.json", {"boot_id": boot, "status": status, "evidence": ref})
    need(status == "PASS", "Display activity and timing are UNVERIFIED")
    return observed


def verify_restored_stock(folder, receipt, stock, prepared):
    current = stock_state(folder, receipt)
    check_device_restoration(stock, current)
    verify_stock_hooks(stock["hooks"], current["hooks"], prepared[1] if prepared else {})
    return current


def restore(folder, receipt, stock, prepared):
    current = verify_restored_stock(folder, receipt, stock, prepared)
    write(folder/"restoration.json", {"status": "PASS", "before_boot": stock["boot_id"],
                                      "after_boot": current["boot_id"], "verified_state": receipt})


def arm_installation(folder, ref, plan, arm, serial, image, previous):
    approved = document(folder, plan, "approved arm plan")
    actual = document(folder, ref, "arm installation")
    need(approved.get("arm") == actual.get("arm") == arm and actual.get("plan") == plan
         and actual.get("serial") == serial and actual.get("image") == image
         and actual.get("before_boot_id") == previous,
         "arm installation identity or approved plan differs")
    rpms, elf = approved.get("rpm_sha256"), approved.get("elf")
    hexsha = re.compile(r"[0-9a-f]{64}")
    need(isinstance(rpms, dict) and rpms and isinstance(elf, dict) and elf
         and all(isinstance(value, str) and hexsha.fullmatch(value) for value in rpms.values())
         and all(isinstance(value, list) and len(value) == 2 and isinstance(value[0], str)
                 and hexsha.fullmatch(value[0]) and isinstance(value[1], dict) for value in elf.values())
         and actual.get("rpm_sha256") == rpms and actual.get("elf") == elf,
         "installed RPMs or ELF/SMACK differ from the approved arm")
    return actual


def arm_start(folder, ref, installed_ref, installed, seen):
    actual = document(folder, ref, "arm boot")
    boot = actual.get("boot_id")
    need(isinstance(boot, str) and boot and boot not in seen and boot != installed["before_boot_id"],
         "boot ID reused across in-boot arms or admission")
    need(actual.get("installation") == installed_ref and actual.get("uid") == 5001
         and all(actual.get(key) == installed[key] for key in ("arm", "serial", "image", "rpm_sha256", "elf")),
         "arm boot does not bind its installation and payload")
    return boot


def sample_metrics(result):
    for name in ("system_pss_kib", "app_pss_kib"):
        need(type(result.get(name)) is int and result[name] >= 0, f"invalid {name}")
    for name, value in result.items():
        if name.endswith(("_kib", "_ms")) or name in {"majflt", "minor_faults", "major_faults"}:
            integral = not name.endswith("_ms")
            if integral:
                need(type(value) is int and value >= 0, f"invalid sample metric {name}")
            else:
                need(type(value) in (int, float) and math.isfinite(value) and value >= 0,
                     f"invalid sample metric {name}")


def check_unique_sample(result, seen):
    timing = result["timing"]
    key = (result["boot_id"], timing["pid"], timing["start_ns"])
    need(key not in seen, "duplicate sample identity")
    seen.add(key)


def approved_cold_service(folder, plan):
    service = document(folder, plan, "approved arm plan").get("cold_service")
    need(isinstance(service, str) and re.fullmatch(r"[A-Za-z0-9_.@-]+\.service", service),
         "arm plan lacks an approved cold restart service")
    return service


def approved_in_boot_rpms(folder, plans):
    """The stock replacement and every arm use the same approved package scope."""
    expected = None
    for arm, ref in plans.items():
        plan = document(folder, ref, "approved arm plan")
        rpms = plan.get("rpm_sha256")
        need(plan.get("arm") == arm and isinstance(rpms, dict) and rpms,
             f"{arm}: approved arm RPM package scope is missing")
        if expected is None:
            expected = rpms
        check_rpm_package_scope(rpms, expected, arm)
    return expected


def check_service_restart(proof, cache, boot, approved):
    if cache == "hot":
        need(proof is None, "hot trial unexpectedly restarted the service")
        return
    need(isinstance(proof, dict) and proof.get("unit") == approved and proof.get("boot_id") == boot,
         "cold trial lacks restart of the approved service on this boot")
    before, after = proof.get("before"), proof.get("after")
    need(all(isinstance(item, dict) for item in (before, after))
         and all(type(item.get(key)) is int and item[key] > 0 for item in (before, after)
             for key in ("pid", "start_ticks"))
         and before["pid"] != after["pid"] and before["start_ticks"] < after["start_ticks"],
         "cold trial reused the service process")


def verify_misses(rows, accepted_refills):
    need(isinstance(rows, list), "missing in-boot missed-trial inventory")
    found = set()
    budget = MissBudget(total=IN_BOOT_MISS_LIMIT)
    for row in rows:
        key = tuple(row[k] for k in ("arm", "boot_id", "cache", "slot"))
        need(type(row["slot"]) is int and type(row["refill"]) is bool
             and key in accepted_refills and key not in found,
             "missed-trial evidence does not bind a unique accepted refill")
        budget.record(row["arm"], row["refill"], row["reason"], row["delay_ms"])
        found.add(key)
    need(found == accepted_refills, "accepted refill is missing its initial missed-trial receipt")


def verify_in_boot(folder):
    receipt = folder/"in-boot-evidence.json"
    need(receipt.is_file(), "missing in-boot-evidence.json with per-arm installation, boot and trial digest references")
    index = read(receipt)
    need(index.get("schema") == "orderfile-in-boot-v1", "missing arm installation and boot binding")
    stock = stock_state(folder, index["admission"])
    prepared = prepare(folder, stock, document(folder, index.get("preparation"), "hook preparation"))
    restored = verify_restored_stock(folder, index["stock_after"], stock, prepared)
    arms = index["arms"]
    need(isinstance(arms, list) and arms and len({record["arm"] for record in arms}) == len(arms),
         "incomplete in-boot evidence")
    expected_rpms = approved_in_boot_rpms(folder, {row["arm"]: row["plan"] for row in arms})
    check_rpm_replacement(document(folder, index.get("stock_rpm_replacement"), "stock RPM replacement inventory"),
                          expected_rpms, "stock")
    smoke = "smoke" in index
    if smoke:
        schedule = index["smoke"]
        need(len(arms) == 2 and "trials_per_cache" not in index and schedule == {"cold": 1, "hot": 2}
             and all(type(count) is int for count in schedule.values()), "incorrect smoke arm or trial scope")
    else:
        count = index["trials_per_cache"]
        need(type(count) is int and count > 0, "invalid in-boot count")
        schedule = {"cold": count, "hot": count}
    boot_ids, samples, refills = set(), set(), set()
    prev = stock["boot_id"]
    for arm in arms:
        check_rpm_replacement(document(folder, arm.get("rpm_replacement"), "arm RPM replacement inventory"),
                              expected_rpms, arm["arm"])
        service = approved_cold_service(folder, arm["plan"])
        install = arm_installation(folder, arm["installation"], arm["plan"], arm["arm"], stock["serial"],
                                   stock["image"], prev)
        boot = arm_start(folder, arm["boot"], arm["installation"], install, boot_ids)
        boot_ids.add(boot)
        prev = boot
        rows = read(artifact(folder, arm["trials"]))
        expected = {(cache, slot) for cache, count in schedule.items() for slot in range(1, count+1)}
        need(len(rows) == len(expected) and {(row["cache"], row["slot"]) for row in rows} == expected,
             "in-boot sample slots are duplicated or missing")
        for row in rows:
            need(row["arm"] == arm["arm"] and type(row["slot"]) is int and type(row["refill"]) is bool,
                 "in-boot sample has the wrong arm or retry marker")
            checked_sample(row, boot, folder, row["cache"], row["slot"], row["refill"], persist=False)
            check_unique_sample(row, samples)
            check_service_restart(row.get("service_restart"), row["cache"], boot, service)
            if row["refill"]:
                refills.add((arm["arm"], boot, row["cache"], row["slot"]))
        verify_observation(folder, arm.get("hook_observation"), prepared[0], boot)
    verify_misses(document(folder, index.get("missed"), "missed trials"), refills)
    need(restored["boot_id"] not in boot_ids, "stock restoration boot reused from an arm")
    return len(samples)


def checked_sample(result, boot, folder, cache, slot, refill, *, persist=True):
    need(isinstance(result, dict) and result.get("boot_id") == boot, "trial was captured in another boot")
    timing = result.get("timing")
    keys = {"pid", "observed_pids", "start_ns", "first_frame_ns", "sample_ns"}
    need(isinstance(timing, dict) and timing.keys() == keys, "trial has no fixed timing and PID receipt")
    pid, start, frame, sample = (timing[k] for k in ("pid", "start_ns", "first_frame_ns", "sample_ns"))
    need(all(type(value) is int and value > 0 for value in (pid, start, frame, sample))
         and start <= frame <= sample and isinstance(timing["observed_pids"], list)
         and all(type(observed) is int and observed > 0 for observed in timing["observed_pids"]),
         "invalid trial clock ordering or PID")
    attempt = folder / (f"{cache}-{slot:02d}" + ("-retry" if refill else ""))
    if persist:
        attempt.mkdir(exist_ok=True)
        write(attempt/"timing.json", timing)
    delay = (sample - frame) / 1e6
    check_sample_window(attempt, pid, timing["observed_pids"], delay)
    latency = (frame-start)/1e6
    need(result.get("sample_delay_ms", delay) == delay and result.get("latency_ms", latency) == latency,
         "adapter timing values differ from receipt")
    sample_metrics(result)
    return {**result, "sample_delay_ms": delay, "latency_ms": latency}
