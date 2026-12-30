"""Read-only evidence and bounded retry for an already observed failed boot."""

from contextlib import nullcontext
from pathlib import PurePosixPath
import re
import shlex

from device_sdb import DeviceBootGateError, check_mount
from provenance import need, write
from remount import scan_remounts
from display import audit_display

UNIT = re.compile(r"[A-Za-z0-9_.:@-]+\.[A-Za-z]+")
RPM_NAME = re.compile(r"[A-Za-z0-9_.+-]+")
CANDIDATE_ARM = "G"
RETRY_CHECKS = {"units_outside_installed_rpms", "payload_and_nevra", "boot_state"}


class BootRetryBudget:
    maximum = 2

    def __init__(self, *, maximum=2):
        need(type(maximum) is int and 0 <= maximum <= 3, "invalid reboot retry limit")
        self.maximum = maximum
        self.used = 0

    def allows(self, used):
        return type(used) is int and 0 <= used <= self.maximum

    def verify(self, used, records, *, arm):
        need(self.allows(used), "candidate reboot retry budget exceeded")
        need(isinstance(records, list) and len(records) == used
             and used <= 1
             and all(row["arm"] == arm and row["reboot_attempted"] is True and row["result"] == "RETRY_PASS"
                     and self.eligible(row["checks"]) for row in records),
             "candidate reboot retry evidence differs from the budget")

    @staticmethod
    def eligible(checks):
        return checks.keys() == RETRY_CHECKS and all(value is True for value in checks.values())

    def boot(self, arm, attempt, inspect, save):
        retry = False
        original = None
        while True:
            try:
                result = attempt(retry)
            except DeviceBootGateError as error:
                if original is not None:
                    original["result"] = "RETRY_FAILED"
                    save(original)
                assessment = inspect(error, retry)
                row = {"arm": arm, **assessment, "reboot_attempted": False}
                if retry:
                    row["result"] = "FAILED_AFTER_RETRY"
                elif not self.eligible(assessment["checks"]):
                    row["result"] = "INELIGIBLE"
                elif not self.allows(self.used + 1):
                    row["result"] = "LIMIT_REACHED"
                else:
                    self.used += 1
                    retry = True
                    row.update(result="RETRY_REQUESTED", reboot_attempted=True)
                    original = row
                    save(row)
                    continue
                save(row)
                raise
            except Exception:
                if original is not None:
                    original["result"] = "RETRY_FAILED"
                    save(original)
                raise
            if original is not None:
                original["result"] = "RETRY_PASS"
                save(original)
            return result


def unit_paths(text):
    properties = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    fragment = properties.get("FragmentPath", "")
    need(fragment and "DropInPaths" in properties and properties.get("ExecStart"),
         "unit fragment, drop-ins or ExecStart unavailable")
    value = properties["ExecStart"]
    programs = re.findall(r"(?:^|\{\s*)path=(/[^;]+?)\s*;", value)
    need(programs and len(programs) == len(re.findall(r"\{\s*path=", value))
         and len(programs) == len(re.findall(r"\bpath=", value)),
         "ExecStart paths are incomplete or ambiguous")
    paths = [fragment, *shlex.split(properties["DropInPaths"]), *programs]
    need(all(PurePosixPath(path).is_absolute() and ".." not in PurePosixPath(path).parts
             and not any(c.isspace() for c in path) and "\\" not in path for path in paths),
         "unresolved unit or ExecStart path")
    return sorted(set(paths))


def read_command(sdb, folder, name, command, results):
    """Retain diagnostic output even when the queried unit is failed."""
    try:
        reply = sdb.read(f'rc=0; {command} 2>&1 || rc=$?; printf "\\nOF_DIAG_RC=%s\\n" "$rc"', timeout=45)
        body, delimiter, status = reply.rpartition("\nOF_DIAG_RC=")
        need(delimiter and status.isdecimal(), "missing diagnostic result marker")
        (folder/name).write_text(body + "\n")
        results[name] = {"exit": int(status)}
        return body if status == "0" else None
    except Exception as error:
        results[name] = {"type": type(error).__name__, "message": str(error)}
        return None


def rpm_owners(sdb, path):
    q = shlex.quote
    resolved = sdb.read("readlink -e -- " + q(path))
    need(resolved.startswith("/") and "\n" not in resolved, "unit or ExecStart could not be resolved")
    owners = set()
    fmt = q(r"%{NAME}\n")
    for subject in sorted({path, resolved}):
        command = f"LC_ALL=C rpm -qf --qf {fmt} -- {q(subject)}"
        raw = sdb.read(f'rc=0; {command} 2>&1 || rc=$?; printf "\\nOF_RPM_RC=%s\\n" "$rc"')
        body, boundary, rc = raw.rpartition("\nOF_RPM_RC=")
        need(boundary and rc.isdecimal(), "missing RPM ownership receipt")
        if rc == "1" and body.strip() == f"file {subject} is not owned by any package":
            continue
        names = body.strip().splitlines()
        need(rc == "0" and names and all(RPM_NAME.fullmatch(name) for name in names), "unverified RPM ownership")
        owners.update(names)
    return {"resolved": resolved, "owners": sorted(owners)}


def capture_units(sdb, folder, units, installed, results):
    read_command(sdb, folder, "failed-units.txt", "systemctl list-units --failed --no-pager", results)
    ownership = {}
    for unit in units:
        need(UNIT.fullmatch(unit) is not None, "unrecognized failed unit name")
        q = shlex.quote(unit)
        for label, command in (
            ("status", f"systemctl status {q} --no-pager -l"),
            ("journal", f"journalctl -b -u {q} --no-pager"),
            ("cat", f"systemctl cat {q} --no-pager"),
        ):
            read_command(sdb, folder, unit + "-" + label + ".txt", command, results)
        show = read_command(sdb, folder, unit + "-properties.txt",
                            f"systemctl show {q} --no-pager -p FragmentPath -p DropInPaths -p ExecStart", results)
        try:
            need(show is not None, "unit ownership properties query failed")
            paths = unit_paths(show)
            records = {path: rpm_owners(sdb, path) for path in paths}
            overlap = sorted({owner for row in records.values() for owner in row["owners"]} & installed)
            ownership[unit] = {"paths": records, "installed_owners": overlap, "outside_group": not overlap}
        except Exception as error:
            ownership[unit] = {"outside_group": False, "reason": str(error)}
    return ownership


def diagnose(session, folder, failed, plan, verify_payload):
    sdb = session.sdb
    boot = failed.state["boot_id"]
    units = sorted(set(failed.state.get("failed_units", [])))
    folder.mkdir()
    write(folder/"gate-error.json", {"boot_id": boot, "type": type(failed).__name__, "message": str(failed)})
    checks = {"units_outside_installed_rpms": False, "payload_and_nevra": False, "boot_state": False}
    results, errors, ownership = {}, {}, {}
    try:
        identity = sdb.identity()
        need(identity["boot_id"] == boot, "device boot changed before diagnostics")
        try:
            units = sorted(set(units) | set(sdb.failed_units()))
        except Exception as error:
            errors["list_failed_units"] = str(error)
        window = (session.read_window(folder, "failed boot diagnostics", expected_boot=boot)
                  if identity["uid"] == 5001 else nullcontext())
        need(identity["uid"] == 5001 or identity["uid"] == 0 and sdb.active_root is not None,
             "diagnostics require SDK or a recorded root window")
        try:
            with window:
                ownership = capture_units(sdb, folder, units, set(plan["training_rpms"]), results)
                remounts = scan_remounts(sdb, folder, "retry", boot)
        except Exception as error:
            errors["root_diagnostics"] = str(error)
        else:
            checks["units_outside_installed_rpms"] = bool(units) and "list_failed_units" not in errors and all(
                ownership[unit]["outside_group"] for unit in units)
            try:
                need(not remounts, "failed boot contains remount records")
                current = sdb.identity()
                need(current["boot_id"] == boot and current["uid"] == 5001 and current["root_mount"] == "ro",
                     "failed boot state is not the same verified ro SDK session")
                check_mount(current, session.expected_mount())
                audit_display(session, folder, "retry", boot, session.display)
                need(set(sdb.failed_units()) <= set(units), "new failed unit appeared during diagnostics")
                checks["boot_state"] = True
            except Exception as error:
                errors["boot_state"] = str(error)
        if sdb._identity_error is None and sdb.identity()["uid"] == 5001:
            try:
                verify_payload(boot)
                checks["payload_and_nevra"] = True
            except Exception as error:
                errors["payload_and_nevra"] = str(error)
    except Exception as error:
        errors["diagnostics"] = str(error)
    write(folder/"diagnosis.json", {"boot_id": boot, "failed_units": units, "checks": checks,
                                   "ownership": ownership, "queries": results, "errors": errors})
    return units, checks
