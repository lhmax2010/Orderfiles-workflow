"""Validate display-connected ARM training and the workload profile receipts."""

import re
import time

from collect import entry_partition
from device_sdb import Collection, DeviceBootGateError, DeviceTargetError, checking
from provenance import artifact, descriptor, need, write

SYSFS = ('for d in /sys/class/drm/card[0-9]*-*; do test -f "$d/status" || continue; '
         'printf "== %s ==\n" "$d"; '
         'for a in status enabled; do printf "%s:\n" "$a"; cat "$d/$a"; done; '
         'if [ -r "$d/modes" ]; then printf "preferred:\n"; head -n 1 "$d/modes"; fi; done')
DRM = ('for f in /sys/kernel/debug/dri/*/state; do '
       'if [ -r "$f" ]; then printf "== %s ==\n" "$f"; cat "$f"; fi; done')
CMA = "awk '/^Cma(Total|Free):/{print}' /proc/meminfo"


def cma_state(output):
    values = {key: int(value) for key, value in re.findall(r"(CmaTotal|CmaFree):\s+(\d+)\s+kB", output)}
    need(values.keys() == {"CmaTotal", "CmaFree"} and 0 <= values["CmaFree"] <= values["CmaTotal"],
         "invalid CMA counters")
    return values


def display_state(sysfs, debug):
    connectors, preferred = {}, {}
    parts = re.split(r"(?m)^== (/sys/class/drm/card[0-9]+-)", sysfs)
    for prefix, record in zip(parts[slice(1, None, 2)], parts[slice(2, None, 2)], strict=True):
        name, _, body = record.partition(" ==\n")
        need(name not in connectors, "connector name is ambiguous across DRM devices")
        observed = dict(re.findall(r"(?m)^(status|enabled):\n([^\n]+)", body))
        need(observed.keys() == {"status", "enabled"}, "incomplete connector status: " + name)
        connectors[name] = observed
        first_mode = re.search(r"(?m)^preferred:\n(\d+x\d+)$", body)
        if first_mode:
            preferred[name] = first_mode[1], prefix + name + "/modes:first"
    connected = [name for name, value in connectors.items()
                 if value["status"] == "connected"]
    display = {"connectors": connectors, "port": None, "crtc": None, "mode": None, "timing": None,
               "active": None, "mode_source": None}
    if len(connected) != 1:
        return display
    port, = connected
    display["port"] = port
    for block in re.split(r"(?m)^== ", debug):
        states = {}
        for entity in re.split(r"(?m)(?=^(?:connector|crtc|plane)\[)", block):
            match = re.match(r"(connector|crtc)\[\d+\]: ([^\n]+)\n", entity)
            if match:
                states[(match[1], match[2])] = entity
        crtc = re.search(r"(?m)^\s*crtc=(\S+)", states.get(("connector", port), ""))
        panel = states.get(("crtc", crtc[1]), "") if crtc else ""
        mode = re.search(r'(?m)^\s*mode:\s*"([^"]+)":\s*([^\n]*)', panel)
        if mode:
            source = block.partition(" ==\n")[0] if block.startswith("/sys/") else "DRM atomic state"
            display.update(crtc=crtc[1], mode=mode[1], timing=mode[2], mode_source=source,
                           active=bool(re.search(r"(?m)^\s*active=1$", panel)))
            return display
    if port in preferred:
        mode, source = preferred[port]
        display.update(mode=mode, mode_source=source)
    return display


def display_gate(display, expected=None, *, required_mode="1920x1080"):
    port = display["port"]
    panel = display["connectors"].get(port)
    connected = [name for name, item in display["connectors"].items() if item["status"] == "connected"]
    matches = (expected is None or (port, display["mode"]) == (expected["port"], expected["mode"]))
    if (connected != [port] or panel != {"status": "connected", "enabled": "enabled"} or display["active"] is False
            or display["mode"] != required_mode or not matches):
        raise DeviceTargetError(f"Display mode or connector state differs: {display}")
    timing = display.get("timing")
    source = display.get("mode_source")
    if display["active"] is not True or not isinstance(timing, str) or not timing.strip() or not source or "/modes:" in source:
        return "UNVERIFIED"
    if expected and expected["timing"] and timing != expected["timing"]:
        raise DeviceTargetError("Display timings differ from the established baseline")
    return "PASS"


def audit_display(collection, folder, phase, boot, expected):
    with collection.read_window(folder, phase + " active HDMI audit", expected_boot=boot):
        display = display_state(collection.sdb.read(SYSFS), collection.sdb.read(DRM))
        cma = cma_state(collection.sdb.read(CMA))
    path = folder/(phase + "-display.json")
    try:
        status = display_gate(display, expected, required_mode=collection.required_mode)
    except DeviceTargetError:
        write(path, {"boot_id": boot, **display, "cma_kib": cma, "status": "FAIL"})
        raise
    receipt = {"boot_id": boot, **display, "cma_kib": cma, "status": status}
    write(path, receipt)
    if status != "PASS":
        raise DeviceTargetError("Display activity and timing are UNVERIFIED")
    verify_display_receipt(receipt, expected, required_mode=collection.required_mode)
    return display


def verify_display_receipt(display, expected, *, required_mode):
    status = display_gate(display, expected, required_mode=required_mode)
    need(status == display.get("status") == "PASS", "candidate display receipt is not PASS")
    cma = display["cma_kib"]
    need(0 <= cma["CmaFree"] <= cma["CmaTotal"], "candidate display or CMA proof differs")


def require_no_oom(log, pid):
    if "TBM_ERROR_OUT_OF_MEMORY" in log:
        raise DeviceTargetError(f"TBM_ERROR_OUT_OF_MEMORY in workload PID {pid}")


def poll_exit(is_present, started, *, now=time.monotonic, sleep=time.sleep):
    deadline = started + 30
    while now() < deadline:
        present = is_present(deadline)
        observed = now()
        if not present and observed <= deadline:
            return observed - started
        if observed >= deadline:
            break
        sleep(min(0.5, deadline - observed))
    return None


def entry_summary(path, pid):
    lines = path.read_text().splitlines()
    head = lines[0].split() if lines else []
    if not (len(lines) >= 2 and head == ["ENTRY_PROCESSv1", str(pid), str(len(lines) - 2), "0"]
            and lines[-1] == "END 0"):
        raise DeviceTargetError(f"invalid entry stream {path.name}: header={head}, end={lines[-1] if lines else None}")
    biases = {}
    for line in lines[1:-1]:
        row = line.split()
        if (len(row) != 4 or not re.fullmatch(r"[a-f0-9]{40}", row[3])
                or not re.fullmatch(r"[a-f0-9]+", row[2])):
            raise DeviceTargetError(f"entry stream has invalid build ID or bias: {path.name}")
        if biases.setdefault(row[3], row[2]) != row[2]:
            raise DeviceTargetError(f"entry stream has multiple biases for build ID {row[3]}: {path.name}")
    return {"events": len(lines) - 2, "end": 0, "biases": biases}


class DisplayCollection(Collection):
    def __init__(self, *args, display=None, required_mode, **kwargs):
        super().__init__(*args, **kwargs)
        self.display = display
        need(re.fullmatch(r"[1-9][0-9]*x[1-9][0-9]*", required_mode), "explicit display resolution required")
        self.required_mode = required_mode

    def reboot(self, folder, phase, expected_boot):
        state = super().reboot(folder, phase, expected_boot)
        try:
            audit_display(self, folder, phase, state["boot_id"], self.display)
        except DeviceTargetError as error:
            raise DeviceBootGateError(str(error), state) from error
        return state

    def before_workload_launch(self, app, folder):
        return cma_state(self.checked_read(CMA))

    def check_workload_launch(self, app, folder, pid, launch_context, log):
        observed = cma_state(self.checked_read(CMA))
        write(folder/f"{pid}-launch.json", {"app_id": app, "pid": pid, "boot_id": self.training_boot,
                                            "before_cma_kib": launch_context, "after_launch_cma_kib": observed})
        require_no_oom(log, pid)

    def verify_workload_exit(self, folder, app, pid, started):
        command = f"if [ -e /proc/{pid}/stat ]; then printf present; fi"
        with checking(f"poll PID {pid} and capture terminate dlog"):
            with self.read_window(folder, f"verify process {pid} exited"):
                elapsed = poll_exit(lambda deadline: self.sdb.read(command, deadline=deadline), started)
                dlog = self.sdb.read(f"dlogutil -d --pid {pid} --color never -v threadtime")
                after = cma_state(self.sdb.read(CMA))
        path = folder/f"{pid}-post-terminate.dlog"
        path.write_text(dlog + "\n")
        write(folder/f"{pid}-exit.json", {"boot_id": self.training_boot, "app_id": app, "pid": pid,
                                         "seconds_after_terminate": elapsed, "exit_observed": elapsed is not None,
                                         "timeout_seconds": 30, "dlog": descriptor(path), "after_exit_cma_kib": after})
        require_no_oom(dlog, pid)
        if elapsed is None:
            raise DeviceTargetError(f"terminated workload PID {pid} still present after 30 seconds")

    def profile_exclusion(self, name, pid, metadata):
        alive = self.sdb.read(f"if [ -d /proc/{pid} ]; then printf yes; fi")
        if alive:
            return "PROCESS_STILL_RUNNING"
        path = self.profiles + "/" + name
        if self.sdb.file_hash(path) != metadata["sha256"]:
            return "SHA256_CHANGED_BEFORE_PULL"
        return None

    def train_and_pull(self, plan, folder, *, retained=None):
        capture = super().train_and_pull(plan, folder, retained=retained)
        coverage = {name: {"mapped": [], "profiled": []} for name in self.targets}
        checks, rejected = {}, {}
        traces = folder/"validated-entry"
        if plan["route"] == "entry":
            traces.mkdir()
            for name, meta in capture["profile_files"].items():
                raw = artifact(folder, meta["artifact"])
                try:
                    checks[name] = entry_summary(raw, meta["pid"])
                except DeviceTargetError as error:
                    rejected[name] = str(error)
        for scene, rows in capture["scenes"].items():
            for row in rows:
                pid = row["pid"]
                identity = {"pid": pid, "app_id": row["app_id"], "scene": scene}
                for name in row["providers"]:
                    coverage[name]["mapped"].append(identity)
                if plan["route"] == "entry" and row.get("entry"):
                    raw = artifact(folder, row["entry"])
                    if raw.name not in rejected:
                        providers = {name: capture["providers"][name] for name in row["providers"]}
                        try:
                            for name in entry_partition(raw, traces/str(pid), pid, providers, "armv7l"):
                                coverage[name]["profiled"].append(identity)
                        except ValueError as error:
                            rejected[raw.name] = str(error)
                if plan["route"] == "temporal":
                    for name in row["providers"]:
                        bid = capture["providers"][name]["deployment"]["packaged_build_id"]
                        if bid in row.get("temporal", {}):
                            coverage[name]["profiled"].append(identity)
        write(folder/"training-coverage.json", {"route": plan["route"], "boot_id": capture["boot_id"],
                                                 "targets": coverage, "checks": checks, "rejected": rejected})
        if rejected:
            raise DeviceTargetError(f"{len(rejected)} entry files failed strict validation")
        return capture
