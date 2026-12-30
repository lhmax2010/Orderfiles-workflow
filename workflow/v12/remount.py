"""Record boot remounts and attribute only the verified installation remount."""

import re
from collections import Counter

from provenance import need, write
from device_sdb import DeviceBootGateError, DeviceTargetError, check_mount, mount_options
from display import DisplayCollection, audit_display

ANSI = re.compile(r"\x1b\[[0-9;]*m")
MOUNT = re.compile(r"\bre-mounted\b", re.I)
STAMP = re.compile(r"^\s*(?:<\d+>)?\[\s*(\d+(?:\.\d+)?)\]")
RW = re.compile(r"\b(?:r/w|rw|read-write)\b", re.I)
RW_PREFIX = "mount -o remount,rw /; "


def classify_remounts(log, boot_done_us, witnessed=()):
    known = Counter(witnessed)
    records = []
    for raw in log.splitlines():
        line = ANSI.sub("", raw)
        if not MOUNT.search(line):
            continue
        stamp = STAMP.match(line)
        seconds = float(stamp[1]) if stamp else None
        if known[line]:
            known[line] -= 1
            source = "INSTALLATION_WINDOW"
        elif seconds is not None and seconds * 1e6 <= boot_done_us:
            source = "BOOT"
        else:
            source = "UNATTRIBUTED"
        records.append({"seconds_since_boot": seconds, "source": source, "line": line})
    return records


def scan_remounts(sdb, folder, phase, boot, *, witnessed=(), reject=True):
    fence = sdb.read("systemctl --no-pager show local-fs.target -p ActiveEnterTimestampMonotonic --value")
    need(fence.isdecimal() and int(fence) > 0, "local-fs.target boot timestamp unavailable")
    rows = classify_remounts(sdb.read("dmesg", timeout=120), int(fence), witnessed)
    unknown = [row for row in rows if row["source"] == "UNATTRIBUTED"]
    write(folder/(phase + "-remounts.json"), {"boot_id": boot, "local_fs_active_us": int(fence),
                                              "status": "BLOCKED" if unknown else "PASS", "records": rows})
    if unknown and reject:
        raise DeviceTargetError(f"{phase}: {len(unknown)} unattributed remounts")
    return rows


class RemountDisplayCollection(DisplayCollection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.remounts = {}
        self.unexpected_remount = False

    def reboot(self, folder, phase, expected_boot):
        state = self.sdb.reboot(readiness_log=folder/(phase + "-readiness.txt"),
                                expected_boot=expected_boot, recoverable=phase == "instrumented")
        self.sdb.root(False)
        try:
            with self.read_window(folder, phase + " remount audit", expected_boot=state["boot_id"]):
                scan_remounts(self.sdb, folder, phase, state["boot_id"])
            try:
                check_mount(state, self.expected_mount())
            except ValueError as error:
                raise DeviceTargetError(str(error)) from error
            audit_display(self, folder, phase, state["boot_id"], self.display)
            state = self.prove_failed_units(folder, phase, state)
        except DeviceTargetError as error:
            raise DeviceBootGateError(str(error), state) from error
        write(folder/(phase + "-readiness.json"), state)
        return state

    def install_rpms(self, prep, rpms, folder, phase, boot):
        known = self.remounts.setdefault(boot, [])
        before = scan_remounts(self.sdb, folder, phase + "-before-install", boot,
                              witnessed=known, reject=phase != "stock")
        if phase == "stock" and any(row["source"] == "UNATTRIBUTED" for row in before):
            self.unexpected_remount = True
        if prep.startswith(RW_PREFIX):
            def root_options():
                return mount_options(self.sdb.identity()["root_mount_line"])

            self.sdb.change(RW_PREFIX.rstrip("; "), root_options,
                            "rw" + self.expected_mount()[2:], phase + " remount root rw")
            after = scan_remounts(self.sdb, folder, phase + "-after-explicit-remount", boot,
                                  witnessed=known, reject=False)
            remaining = Counter(row["line"] for row in after) - Counter(row["line"] for row in before)
            source = self.sdb.identity()["root_mount_line"].split()[0].rsplit("/", 1)[-1]
            written = list(remaining.elements())
            if len(written) == 1 and f"({source})" in written[0] and RW.search(written[0]):
                known.append(written[0])
                write(folder/(phase + "-own-remount.json"), {"boot_id": boot, "phase": phase,
                                                               "source": "INSTALLATION_WINDOW",
                                                               "command": RW_PREFIX.rstrip("; "), "line": written[0]})
            prep = prep.removeprefix(RW_PREFIX)
        observed = scan_remounts(self.sdb, folder, phase + "-install-remounts", boot,
                                 witnessed=known, reject=phase != "stock")
        self.unexpected_remount |= any(row["source"] == "UNATTRIBUTED" for row in observed)
        return super().install_rpms(prep, rpms, folder, phase, boot)

    def finish_install(self, before, folder, *, resumed_boot=None):
        boot = resumed_boot or before["boot_id"]
        scan_remounts(self.sdb, folder, "instrumented-before-reboot", boot,
                      witnessed=self.remounts.get(boot, []))
        return super().finish_install(before, folder, resumed_boot=resumed_boot)
