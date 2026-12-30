"""Require direct, same-identity check results before admitting the lone checker failure."""

import re
import shlex

from device_sdb import DeviceTargetError, PRIVILEGE_CHECKER
from provenance import digest, need, write

BOOT_RACE = "PRIVILEGE_CHECKER_BOOT_RACE"
DB_FILES = tuple(f"/opt/dbspace/.{name}.db{suffix}"
                 for name in ("policy", "privacy") for suffix in ("", ".bak", "-failed"))
RUN_AS_CHECKER = ("systemd-run", "--wait", "--pipe", "--uid=security_fw", "--gid=security_fw",
                  "-p", "SmackProcessLabel=System::Privileged")
CHECK_NAMES = ("policy", "privacy", "policy_backup", "privacy_backup")
CHECK_ROOT = "/usr/share/privilege-manager/"
APPROVED = {
    "policy": [CHECK_ROOT + "policy_db_updater.sh", "--check"],
    "privacy": [CHECK_ROOT + "privacy_db_updater.sh", "--check"],
    "policy_backup": [CHECK_ROOT + "check-integrity", CHECK_ROOT + ".policy.db.bkup"],
    "privacy_backup": [CHECK_ROOT + "check-integrity", CHECK_ROOT + ".privacy.db.bkup"],
}
COMMAND_SHA256 = digest({"identity": RUN_AS_CHECKER, "checks": APPROVED})


def admitted(evidence):
    failed = evidence["failed_units"]
    if failed == []:
        return "BASELINE"
    if (failed == [PRIVILEGE_CHECKER]
            and set(evidence.get("checks", {})) == set(CHECK_NAMES)
            and all(type(evidence["checks"][name].get("exit")) is int and evidence["checks"][name]["exit"] == 0
                    and evidence["checks"][name].get("argv") == APPROVED[name] for name in CHECK_NAMES)
            and evidence.get("commands_sha256") == COMMAND_SHA256
            and set(evidence.get("pinned_sha256", {})) == set(DB_FILES)
            and all(re.fullmatch(r"[a-f0-9]{64}", value) for value in evidence["pinned_sha256"].values())
            and evidence.get("observed_sha256") == evidence["pinned_sha256"]):
        return BOOT_RACE
    raise DeviceTargetError(f"privilege-checker boot evidence rejected: failed units {failed}")


class PrivilegeBootProof:
    def __init__(self, commands, hashes, *, commands_sha256=None):
        need(commands == APPROVED and commands_sha256 == COMMAND_SHA256, "unapproved checker commands or digest")
        need(set(hashes) == set(DB_FILES) and all(re.fullmatch(r"[a-f0-9]{64}", value)
                                                for value in hashes.values()), "pinned database hashes are incomplete")
        self.commands = {name: tuple(APPROVED[name]) for name in CHECK_NAMES}
        self.hashes = hashes

    def __call__(self, collection, folder, phase, state):
        boot = state["boot_id"]
        units = state["failed_units"]
        receipt = {"boot_id": boot, "failed_units": units, "status": "REJECTED", "checks": {}}
        path = folder/(phase + "-privilege-checker.json")
        try:
            if units == [PRIVILEGE_CHECKER]:
                receipt["pinned_sha256"] = self.hashes
                receipt["commands_sha256"] = COMMAND_SHA256
                with collection.read_window(folder, phase + " privilege-checker direct proof", expected_boot=boot):
                    for label, argv in self.commands.items():
                        command = shlex.join((*RUN_AS_CHECKER, *argv))
                        result = collection.sdb.shell(f"rc=0; {command} || rc=$?; "
                                                      'printf "\\nOF_CHECK_STATUS=%s\\n" "$rc"')
                        output, separator, status = result.rpartition("OF_CHECK_STATUS=")
                        need(separator and status.isdecimal(), f"incomplete privilege-checker command result: {label}")
                        receipt["checks"][label] = {"argv": list(argv), "exit": int(status), "output": output.rstrip()}
                    receipt["observed_sha256"] = {name: collection.sdb.file_hash(name) for name in DB_FILES}
            receipt["status"] = admitted(receipt)
        finally:
            write(path, receipt)
        return receipt
