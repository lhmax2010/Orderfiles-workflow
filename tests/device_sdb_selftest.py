#!/usr/bin/env python3
"""Exercise device-sdb gates and restoration without contacting a board."""

from base64 import b64encode
from contextlib import nullcontext
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
from ipaddress import IPv4Address
from pathlib import Path
import fcntl
import json
import os
import re
import shutil
from types import SimpleNamespace
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "workflow" / name)
                for name in ("v1", "generic")]
from collect import check_device_restoration, device_lock, device_round, device_scene
from device_hooks import CACHE, HOOKS, POLICY, SHADER, snapshot_hooks
from device_licenses import LicenseCleanup, LicenseGateError, ROOT as LICENSE_ROOT
from device_sdb import (Collection, DeviceIdentityError, DeviceRebootError, DeviceUnexpectedBoot, Sdb,
                        DeviceBootGateError, DeviceCheckError, DeviceTargetError, ProfileRootOffError,
                        SdbCommandError, SdbMutationError, SdbTransportError,
                        PRIVILEGE_CHECKER, PRIVILEGE_CHECKER_SIDE_EFFECT, check_mount, failed_unit_policy,
                        profile_listing_command, profile_names, smack_access, smack_denials, verify_package_files)
from privilege_boot import APPROVED, BOOT_RACE, COMMAND_SHA256, DB_FILES, PrivilegeBootProof, admitted
from provenance import descriptor, digest, read, sha, write, parse_json


class FakeTransport:
    def __init__(self, failure=None):
        self.failure = failure
        self.calls = []

    def admit_and_backup(self, plan, folder):
        self.calls.append("backup")
        return {"uid": 5001, "root_mount": "ro", "boot_id": "stock",
                "elf": {"library": ["sha", "label"]}}

    def install_and_reboot(self, plan, before, folder):
        self.calls.append("install")
        if self.failure == "install":
            raise ValueError("rpm transaction failed")

    def train_and_pull(self, plan, folder):
        self.calls.append("train")
        if self.failure == "training":
            raise ValueError("launch failed")
        return {"route": plan["route"], "boot_id": "instrumented"}

    def restore_and_verify(self, plan, before, folder):
        self.calls.append("restore")
        return {**before, "boot_id": "restored",
                "root_mount": "rw" if self.failure == "restore" else "ro"}


# Numeric addresses are needed by Sdb initialization and the mocked TCP reconnect path.
TEST_PRIMARY = f"{IPv4Address(0xc0000201)}:26101"
TEST_SECONDARY = f"{IPv4Address(0xc0000202)}:26101"


def rejects(call, reason):
    try:
        call()
    except ValueError as error:
        assert reason in str(error), error
    else:
        raise AssertionError("invalid device receipt passed")


def license_cases(root):
    verification = {"fixture": ["expected missing paths"]}
    payload = b"RPM license\n"
    checksum = sha256(payload).hexdigest()
    filenames = ("LICENSE", "LICENSE.BSD-3-Clause", "LICENSE.CC0-1.0", "LICENSE.MIT",
                 "LICENSE.Unlicense", "LICENSE.Zlib")
    inventory = {name: {f"{LICENSE_ROOT}/{name}": None,
                        **{f"{LICENSE_ROOT}/{name}/{file}": checksum for file in filenames}}
                 for name in ("dali3", "dali3-adaptor")}
    allowed = {name: set(items) for name, items in inventory.items()}
    rejects(lambda: LicenseCleanup(inventory, {"dali3": allowed["dali3"]}, None, verification),
            "outside baseline missing list")

    for mode, reason in (("ok", ""), ("present", "pre-install absence"),
                         ("sha", "post-install payload"), ("extra", "post-install payload")):
        folder = root / ("license-" + mode)
        folder.mkdir()
        local = folder/"licenses"
        local.mkdir()
        first, last = (local/name for name in inventory)

        class Local:
            def identity(self):
                return {"uid": 0, "boot_id": "boot", "root_mount": "rw"}

            def shell(self, command, timeout=80):
                # Allow room for the service prefix and Sdb.shell's framing.
                assert len(command.encode()) + 128 <= 2048, "SDB shell service exceeds 2 KiB"
                if command == "rpm fixture":
                    for directory in (first, last):
                        directory.mkdir()
                        for file in filenames:
                            bad = mode == "sha" and directory == last and file == filenames[-1]
                            (directory/file).write_bytes(b"bad" if bad else payload)
                    if mode == "extra":
                        (last/"other").touch()
                    return ""
                result = subprocess.run(["bash", "-ec", command.replace(LICENSE_ROOT, str(local))],
                                        capture_output=True, text=True, timeout=timeout)
                if result.returncode:
                    raise ValueError("fixture shell failed")
                return result.stdout.replace(str(local), LICENSE_ROOT).rstrip("\n")

            script = shell
            read = shell

            def mutate(self, action, probe, operation):
                return action()

        cleanup = LicenseCleanup(inventory, allowed, lambda _: verification, verification)
        if mode == "present":
            last.mkdir()
        run = lambda: cleanup.install(Local(), "rpm fixture", folder, "fixture", "boot")
        receipt = folder/"fixture-licenses.json"
        if reason:
            rejects(run, reason)
            assert read(receipt)["removed"] == []
            assert (first/"LICENSE").exists() == (mode != "present")
            assert last.is_dir()
        else:
            run()
            evidence = read(receipt)
            assert not list(local.iterdir()) and evidence["status"] == "PASS"
            assert len(evidence["removed"]) == 14
            assert {row["sha256"] for row in evidence["removed"]} == {checksum, None}
            assert evidence["rpm_verify"] == verification


def transport_cases(root):
    sdb = Sdb(TEST_PRIMARY, "serial", "image")
    sdb.retry_log = root/"retries.jsonl"

    def reply(exit_status, marker_status=None, body=b""):
        def run(action, command, **kwargs):
            marker = re.search(r"__OF_[0-9a-f]+__", command)[0].encode()
            output = body if marker_status is None else body + b"\n" + marker + str(marker_status).encode() + b"\n"
            return subprocess.CompletedProcess([], exit_status, stdout=output)
        return run

    for status, body in ((0, b""), (1, b""), (1, b"error: target not found")):
        with patch.object(sdb, "run", side_effect=reply(status, body=body)):
            try:
                sdb.shell("cat /proc/cpuinfo")
            except SdbTransportError:
                pass
            else:
                raise AssertionError("missing marker was not classified as transport failure")
    with patch.object(sdb, "connect") as connect, patch.object(sdb, "run", side_effect=reply(1, 7)):
        try:
            sdb.read("cat /proc/cpuinfo")
        except SdbCommandError as error:
            assert "exit 7" in str(error)
        else:
            raise AssertionError("documented device command failure was swallowed")
        connect.assert_not_called()

    error = SdbTransportError("lost completion marker")
    with (patch.object(sdb, "connect") as connect,
          patch.object(sdb, "shell", side_effect=[error, error, error, "verified"]) as shell):
        assert sdb.read("cat /proc/cpuinfo") == "verified" and shell.call_count == 4
        assert connect.call_count == 3 and all(call.kwargs["retries"] == 0 for call in connect.call_args_list)
    with patch.object(sdb, "connect") as connect, patch.object(sdb, "shell", side_effect=error) as shell:
        rejects(lambda: sdb.read("cat /proc/cpuinfo"), "lost completion")
        assert connect.call_count == 3 and shell.call_count == 4
    for status, replays in (("APPLIED", 0), ("UNCHANGED", 1), ("PARTIAL", 0)):
        with (patch.object(sdb, "connect") as connect,
              patch.object(sdb, "shell", side_effect=[error, "retry complete"]) as action):
            apply = lambda: sdb.mutate(action, lambda: (status, "readback"), "test write")
            if status == "PARTIAL":
                try:
                    apply()
                except SdbMutationError:
                    pass
                else:
                    raise AssertionError("partial write replayed")
            else:
                assert apply() == ("retry complete" if replays else "readback")
            assert action.call_count == replays + 1 and connect.call_count == 1


def hook_before_reboot_cases(root):
    assert failed_unit_policy([], []) == "BASELINE"
    assert failed_unit_policy([], [PRIVILEGE_CHECKER], allow_privilege_checker=True) == PRIVILEGE_CHECKER_SIDE_EFFECT
    rejects(lambda: failed_unit_policy([], [PRIVILEGE_CHECKER]), "failed systemd units differ")
    rejects(lambda: failed_unit_policy([], [PRIVILEGE_CHECKER, "other.service"], allow_privilege_checker=True),
            "failed systemd units differ")

    folder = root/"hook-order"
    folder.mkdir()
    (folder/"hooks.tar").write_bytes(b"stock archive")
    hooks = {"entries": {"file": {"type": "file", "uid": 5001, "mode": 0o644, "smack": {}}}}
    stock = {"boot_id": "stock", "hooks": hooks, "root_mount_line": "/dev/root / ext4 ro,relatime 0 0"}
    board = Sdb(TEST_PRIMARY, "serial", "image")
    events = []
    collection = Collection(board, stock, None,
                            license_cleanup=SimpleNamespace(check_window=lambda _, boot: events.append(("rw", boot))))
    plan = {"hooks": list(HOOKS), "targets": {}, "stock_rpms": {"fixture": {}}, "training_rpms": {"fixture": {}}}
    collection.paths(plan)
    collection.helper = None

    def reboot(_folder, _phase, boot):
        events.append(("reboot", boot))
        return {"boot_id": "instrumented", "failed_unit_policy": "BASELINE"}

    with (patch.object(board, "root"), patch.object(board, "change"),
          patch.object(board, "read", return_value="10.0 0.0"),
          patch.object(board, "shell"), patch.object(board, "file_hash", return_value=sha(folder/"hooks.tar")),
          patch.object(collection, "record_boot"), patch.object(collection, "write_prefix", return_value=""),
          patch.object(collection, "set_profile_labels"), patch.object(collection, "check_smack_journal"),
          patch.object(collection, "install_rpms", side_effect=lambda *_: events.append("install and licenses")),
          patch.object(collection, "reboot", side_effect=reboot), patch.object(collection, "check_instrumented_boot"),
          patch("device_sdb.restore_hooks", side_effect=lambda *args: events.append("hooks") or hooks)):
        collection.install_and_reboot(plan, stock, folder)
        assert events == ["install and licenses", ("rw", "stock"), "hooks", ("rw", "stock"), ("reboot", "stock")]
        config_hash = sha256(collection.profile_environment(legacy_doubled=True).encode()).hexdigest()
        with patch.object(collection, "profile_config_state", return_value=[(True, config_hash)] * 2):
            with patch.object(collection, "remove_old_entries"):
                events.clear()
                collection.finish_install(stock, folder, resumed_boot="already-installed")
                assert events == [("rw", "already-installed"), "hooks", ("rw", "already-installed"),
                                  ("reboot", "already-installed")]
    assert read(folder/"instrumented-hooks.json")["hooks"] == hooks
    config = collection.profile_environment()
    assert "/%p.entry" in config and "/%b-%p.profraw" in config and "%%" not in config
    assert "%%p.entry" in collection.profile_environment(legacy_doubled=True)
    assert smack_access('/usr/lib/liborderfile-entry.so access="_"') == "_"
    assert smack_access('/opt/dali-profiles access="*"') == "*"
    app = 'AVC lsm=SMACK action=denied subject="User::Pkg::ise" name="liborderfile-entry.so"'
    system = 'AVC lsm=SMACK action=denied subject="System" path="/opt/dali-profiles/1956.entry"'
    sdk = 'AVC lsm=SMACK action=denied subject="User::Shell" pid=22135 comm="ls" path="/opt/dali-profiles/995.entry"'
    unknown = 'AVC lsm=SMACK action=denied object="/opt/dali-profiles"'
    similar = 'AVC lsm=SMACK action=denied subject="User::ShellExtra" path="/opt/dali-profiles"'
    unrelated = 'AVC lsm=SMACK action=denied subject="liborderfile-entry.so" path="/opt/dali-profiles-other/file"'
    allowed = 'AVC lsm=SMACK action=allowed subject="System" name="liborderfile-entry.so"'
    assert smack_denials([sdk, app, system, unknown, similar, unrelated, allowed],
                         "/opt/dali-profiles") == ([app, system, unknown, similar], [sdk])

    folder = root/"smack-subjects"
    folder.mkdir()
    board = Sdb(TEST_PRIMARY, "serial", "image")
    collection = Collection(board, {}, None)
    collection.training_boot = "training"
    collection.profiles = "/opt/dali-profiles"
    with (patch.object(collection, "read_window", return_value=nullcontext()),
          patch.object(board, "identity", return_value={"boot_id": "training"}),
          patch.object(board, "read", return_value=sdk + "\nOF_JOURNAL_LINES=1") as journal):
        collection.check_smack_journal(folder, "sdk-only")
        sdk_only = read(folder/"sdk-only-smack.json")
        assert sdk_only["user_shell_denial_count"] == 1 and sdk_only["denial_count"] == 0
        journal.return_value = "\n".join([sdk, app, system, "OF_JOURNAL_LINES=3"])
        rejects(lambda: collection.check_smack_journal(folder, "mixed"), "2 profile SMACK denials")
        mixed = read(folder/"mixed-smack.json")
        assert mixed["denial_count"] == 2 and mixed["user_shell_denials"] == [sdk]


def resident_startup_cases(root):
    required = {"homescreen": [21], "keyboard": [22], "systemui": [23]}
    clean = {"root_mount": "ro", "root_mount_line": "/dev/root / ext4 ro,relatime 0 0",
             "apps": required, "failed_units": [], "rpm_verify": {}, "elf": {}}
    state = {**clean, "boot_id": "instrumented", "apps": {**required, "homescreen": [], "keyboard": []},
             "failed_units": [PRIVILEGE_CHECKER], "nevra_missing": []}

    def collection():
        board = Sdb(TEST_PRIMARY, "serial", "image")
        instance = Collection(board, clean, lambda _: dict(state), license_cleanup=object())
        instance.training_boot = state["boot_id"]
        instance.targets = {}
        return board, instance

    _, early = collection()
    rejects(lambda: early.check_instrumented_boot(root), "resident apps homescreen, keyboard")
    board, delayed = collection()
    with (patch.object(board, "read", side_effect=["instrumented", "homescreen (21)\nkeyboard (22)\nsystemui (23)",
                                                  "instrumented"]),
          patch.object(board, "failed_units", return_value=[PRIVILEGE_CHECKER]),
          patch("device_sdb.time.monotonic", return_value=10), patch("device_sdb.time.sleep") as wait):
        delayed.check_instrumented_boot(root, deadline=40)
        wait.assert_called_once_with(5)
    receipt = read(root/"instrumented-boot.json")
    assert receipt["apps"] == required and receipt["failed_unit_policy"] == PRIVILEGE_CHECKER_SIDE_EFFECT


def filename_and_failure_cases(root):
    assert profile_names("f\t956.entry\nf\t%970.entry\n", "entry") == {
        "files": ["%970.entry", "956.entry"], "matching": ["956.entry"], "percent_prefixed": ["%970.entry"]}
    temporal = "b" * 40 + "-956.profraw"
    assert profile_names("f\t" + temporal, "temporal")["matching"] == [temporal]
    assert not profile_names("o\t956.entry", "entry")["matching"]
    directory = root/"profile filenames"
    directory.mkdir()
    (directory/"956.entry").touch()
    (directory/"970.entry").symlink_to("956.entry")
    (directory/"%971.entry").touch()
    command = profile_listing_command(str(directory))
    assert "-printf" not in command
    observed = subprocess.check_output(["sh", "-ec", command], text=True)
    assert profile_names(observed, "entry") == {
        "files": ["%971.entry", "956.entry", "970.entry"], "matching": ["956.entry"],
        "percent_prefixed": ["%971.entry"]}
    try:
        profile_names("unexpected listing", "entry")
    except DeviceCheckError:
        pass
    else:
        raise AssertionError("malformed listing passed")
    for failure, health, restored in (
        (DeviceTargetError("invalid filenames"), {"boot_id": "new"}, True),
        (DeviceCheckError("permission denied"), {"boot_id": "new", "recovery_directory": "/opt/fixture"}, False),
        (DeviceCheckError("permission denied"), DeviceTargetError("SMACK denial"), True),
    ):
        folder = root/f"failure-{type(failure).__name__}-{restored}"
        fake = FakeTransport()
        fake.confirm_healthy_after_tool_failure = lambda _: health
        with patch.object(fake, "train_and_pull", side_effect=failure):
            if isinstance(health, Exception):
                def unhealthy(_):
                    raise health
                fake.confirm_healthy_after_tool_failure = unhealthy
            rejects(lambda: device_round(fake, {"route": "entry"}, folder),
                    str(health if isinstance(health, Exception) else failure))
        assert ("restore" in fake.calls) == restored
        if not restored:
            assert read(folder/"check-tool-failed.json")["preserved"]
            assert not (folder/"restoration.json").exists()


def read_window_cases(root):
    folder = root/"raw-windows"
    folder.mkdir()
    board = Sdb(TEST_PRIMARY, "serial", "image")
    collection = Collection(board, {}, None)
    collection.training_boot = "training"
    uid = 5001

    def identity():
        return {"uid": uid, "boot_id": "training"}

    def root_switch(enable):
        nonlocal uid
        uid = 0 if enable else 5001

    with patch.object(board, "identity", side_effect=identity), patch.object(board, "root", side_effect=root_switch) as calls:
        with collection.read_window(folder, "raw profiles") as receipt:
            assert uid == 0
            receipt["files"] = ["1956.entry"]
        assert [call.args for call in calls.call_args_list] == [(True,), (False,)]
    receipt, = (parse_json(line) for line in (folder/"root-windows.jsonl").read_text().splitlines())
    assert (receipt["uid_before"], receipt["uid_on"], receipt["uid_after"]) == (5001, 0, 5001)
    assert receipt["status"] == "PASS" and receipt["files"] == ["1956.entry"]

    def stuck(enable):
        if enable:
            root_switch(True)

    with patch.object(board, "identity", side_effect=identity), patch.object(board, "root", side_effect=stuck):
        try:
            with collection.read_window(folder, "root off failure"):
                pass
        except ProfileRootOffError as blocked:
            assert blocked.receipt["uid_after"] == 0
            receipt = blocked.receipt
        else:
            raise AssertionError("missing SDK UID gate")
        fake = FakeTransport()
        fake.base = "/opt/fixture"
        with patch.object(fake, "train_and_pull", side_effect=ProfileRootOffError("UID remains 0", receipt)):
            rejects(lambda: device_round(fake, {"route": "entry"}, folder/"stop"), "UID remains 0")
        assert "restore" not in fake.calls and read(folder/"stop/check-tool-failed.json")["preserved"]

def retained_training_cases(root):
    folder = root/"retained-training"
    folder.mkdir()
    board = Sdb(TEST_PRIMARY, "serial", "image")
    collection = Collection(board, {}, None)
    collection.training_boot = "training"
    collection.training_failed_policy = "BASELINE"
    collection.targets = {}
    first_log = folder/"first.dlog"
    first_log.write_text("test first frame")
    first = {"app_id": "first", "pid": 1956, "boot_id": "training", "normal_exit": True,
             "maps": descriptor(first_log), "frame_log": descriptor(first_log)}
    plan = {"route": "entry", "apps": ["first", "second"]}
    retained = {"first": first, "sizes": {"1956.entry": 2, "995.entry": 3}, "pretraining": ["995.entry"]}
    called = []

    def observe(app, folder, *, launch):
        called.append(app)
        return {"app_id": app, "pid": 2000 + len(called)}

    with (patch.object(board, "retry_read"), patch.object(collection, "record_boot"),
          patch.object(collection, "check_profile_filenames") as names, patch.object(collection, "pull_profiles") as pull,
          patch.object(collection, "observe", side_effect=observe)):
        capture = collection.train_and_pull(plan, folder, retained=retained)
    assert capture["scenes"]["TRAIN"][0] == first
    assert called == ["second", "first", "second", "second", "first", "ise-default-dali", "org.tizen.systemui"]
    assert names.call_args.kwargs == {"retained": retained["sizes"]}
    assert pull.call_args.args[-1] == ["995.entry"]

    collection.profiles = "/opt/fixture-profiles"
    uid = 5001
    payload = {"1956.entry": b"ok", "995.entry": b"old"}

    def root_switch(enabled):
        nonlocal uid
        uid = 0 if enabled else 5001

    def pull_file(path, raw):
        assert uid == 0
        local = raw/Path(path).name
        local.write_bytes(payload[local.name])
        return local

    def metadata(name):
        assert uid == 0
        return {"name": name, "bytes": len(payload[name]), "sha256": sha256(payload[name]).hexdigest()}

    with (patch.object(board, "identity", side_effect=lambda: {"uid": uid, "boot_id": "training"}),
          patch.object(board, "root", side_effect=root_switch),
          patch.object(board, "read", return_value="f\t995.entry\nf\t1956.entry"),
          patch.object(board, "pull", side_effect=pull_file),
          patch.object(collection, "profile_metadata", side_effect=metadata)):
        bound = {"TRAIN": [{"pid": 1956}, {"pid": 995}], "HELD_OUT": []}
        raw = collection.pull_profiles(folder, folder/"raw", "entry", bound, ["995.entry"])
    assert uid == 5001 and raw["995.entry"]["origin"] == "pretraining"
    assert bound["TRAIN"][0]["entry"] == raw["1956.entry"]["artifact"] and "entry" not in bound["TRAIN"][1]

    bid = "a" * 40
    old, new = f"{bid}-998.profraw", f"{bid}-2010.profraw"
    payload.update({old: b"old temporal", new: b"new temporal"})
    collection.targets = {"lib": {"link": {"deployment": {"packaged_build_id": bid}}}}
    observed_listing = ["f\t" + old]

    def listing(command):
        assert uid == 0
        return "\n".join(observed_listing)

    with (patch.object(board, "identity", side_effect=lambda: {"uid": uid, "boot_id": "training"}),
          patch.object(board, "root", side_effect=root_switch),
          patch.object(board, "read", side_effect=listing),
          patch.object(board, "pull", side_effect=pull_file),
          patch.object(collection, "profile_metadata", side_effect=metadata)):
        pretraining = collection.inventory_pretraining(folder, "temporal")
        observed_listing.append("f\t" + new)
        bound = {"TRAIN": [{"pid": 998, "providers": ["lib"]}, {"pid": 2010, "providers": ["lib"]}],
                 "HELD_OUT": []}
        raw = collection.pull_profiles(folder, folder/"raw", "temporal", bound, pretraining)
    assert uid == 5001 and pretraining == [old] and raw[old]["origin"] == "pretraining"
    assert bound["TRAIN"][0]["temporal"] == {} and bound["TRAIN"][1]["temporal"] == {bid: raw[new]["artifact"]}


def lock_child_cases(root):
    locks = [root/"test-board-one.lock", root/"test-board-two.lock"]
    output = root/"sdb-child-fds.jsonl"
    fake = root/"sdb-fd-check"
    fake.write_text(f"#!{sys.executable} -B\n" + r"""
import json, os, sys
from ipaddress import IPv4Address
from pathlib import Path
entries = Path(f"/proc/{os.getpid()}/fd")
links = []
for fd in entries.iterdir():
    try:
        links.append(os.readlink(fd))
    except FileNotFoundError:
        pass
with Path(OUTPUT).open("a") as stream:
    stream.write(json.dumps({"args": sys.argv[1:], "fds": links}) + "\n")
""".replace("OUTPUT", repr(str(output))))
    fake.chmod(0o755)
    sdb = Sdb(TEST_PRIMARY, "serial", "image", executable=str(fake))
    with device_lock(*locks, blocking=True) as receipt:
        assert [row["inode"] for row in receipt] == [path.stat().st_ino for path in locks]
        held = [int(fd.name) for fd in Path("/proc/self/fd").iterdir()
                if fd.is_symlink() and os.path.realpath(fd) in {str(path) for path in locks}]
        assert len(held) == 2
        for fd in held:
            os.set_inheritable(fd, True)
        try:
            with patch.object(sdb, "verify_serial"):
                sdb.connect(retries=0)
                sdb.run("shell", ":")
        finally:
            for fd in held:
                os.set_inheritable(fd, False)
    children = [parse_json(line) for line in output.read_text().splitlines()]
    assert len(children) == 2 and [row["args"][0] for row in children] == ["connect", "-s"]
    assert all(not set(map(str, locks)).intersection(row["fds"]) for row in children)


def privilege_boot_cases(root):
    folder = root/"direct-privilege-proof"
    folder.mkdir()
    board = Sdb(TEST_PRIMARY, "serial", "image")
    collection = Collection(board, {}, None)
    commands = deepcopy(APPROVED)
    pinned = dict.fromkeys(DB_FILES, "a" * 64)
    proof = PrivilegeBootProof(commands, pinned, commands_sha256=COMMAND_SHA256)
    state = {"boot_id": "test", "failed_units": [PRIVILEGE_CHECKER]}
    with (patch.object(collection, "read_window", return_value=nullcontext()) as window,
          patch.object(board, "shell", return_value="checked\nOF_CHECK_STATUS=0") as calls,
          patch.object(board, "file_hash", side_effect=pinned.__getitem__)):
        assert proof(collection, folder, "clear", {**state, "failed_units": []})["status"] == "BASELINE"
        window.assert_not_called()
        witness = proof(collection, folder, "accepted", state)
    assert witness["status"] == BOOT_RACE and read(folder/"accepted-privilege-checker.json") == witness
    assert calls.call_count == 4 and window.call_count == 1
    assert all("--uid=security_fw --gid=security_fw -p SmackProcessLabel=System::Privileged" in call.args[0]
               for call in calls.call_args_list)
    for section, key, value in (("checks", "policy", {"exit": 1}),
                                ("observed_sha256", DB_FILES[0], "b" * 64)):
        bad = deepcopy(witness)
        bad[section][key] = value
        rejects(lambda: admitted(bad), "boot evidence rejected")
    rejects(lambda: admitted({**witness, "failed_units": [PRIVILEGE_CHECKER, "extra.service"]}),
            "boot evidence rejected")
    stock = {"boot_id": "test", "uid": 5001, "root_mount": "ro", "failed_units": [PRIVILEGE_CHECKER],
             "failed_unit_policy": BOOT_RACE, "privilege_checker": witness}
    clear = {"boot_id": "new", "uid": 5001, "root_mount": "ro", "failed_units": [],
             "failed_unit_policy": "BASELINE", "privilege_checker":
             {"boot_id": "new", "failed_units": [], "status": "BASELINE"}}
    check_device_restoration(stock, clear)
    rejects(lambda: check_device_restoration(stock, {**clear, "privilege_checker": witness}),
            "stock boot privilege proof differs")


def main():
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        license_cases(root)
        privilege_boot_cases(root)
        lock_child_cases(root)
        transport_cases(root)
        hook_before_reboot_cases(root)
        resident_startup_cases(root)
        filename_and_failure_cases(root)
        read_window_cases(root)
        retained_training_cases(root)
        for route in ("entry", "temporal"):
            transport = FakeTransport()
            out = root / route
            receipt = device_round(transport, {"route": route}, out)
            assert transport.calls == ["backup", "install", "train", "restore"]
            assert read(out / "receipt.json") == receipt

        for failure, message in (("install", "transaction failed"), ("training", "launch failed"),
                                 ("restore", "DEVICE_STOCK_RESTORE_MISMATCH")):
            transport = FakeTransport(failure)
            out = root / failure
            rejects(lambda: device_round(transport, {"route": "entry"}, out), message)
            assert transport.calls[-1] == "restore" and not (out / "receipt.json").exists()
            if failure == "restore":
                assert (out / "restoration-failed.json").is_file()

        entry = root / "entry" / "receipt.json"
        receipt = read(entry)
        payload = root / "elf"
        payload.write_bytes(b"fake provider used only for receipt validation")
        provider = {"packaged_elf": descriptor(payload), "deployment": {"packaged_build_id": "aa"}}
        maps = root / "maps"
        maps.write_text("evidence")
        app = "example.app"
        capture = receipt["capture"]
        capture.update(launch_app_ids=[app], workload_app_ids=[app], providers={"libexample.so": provider})
        capture["scenes"] = {"TRAIN": [{"pid": 42, "start_ticks": 7, "normal_exit": True,
                                       "boot_id": "instrumented", "app_id": app,
                                       "providers": ["libexample.so"], "maps": descriptor(maps)}]}
        write(entry, receipt)
        build = {"links": {"libexample.so": provider}}
        args = ({"architecture": "armv7l"}, {"device_capture_receipts": {"entry": entry}},
                build, root, "TRAIN", "entry", digest([app]))
        output = device_scene(*args)
        assert output["coverage"] == {"libexample.so": 0} and not output["raw"]

        capture["scenes"]["TRAIN"][0]["normal_exit"] = False
        write(entry, receipt)
        rejects(lambda: device_scene(*args), "no independent exit evidence")
        capture["scenes"]["TRAIN"][0]["normal_exit"] = True
        capture["scenes"]["TRAIN"][0]["boot_id"] = "old"
        write(entry, receipt)
        rejects(lambda: device_scene(*args), "no independent exit evidence")
        capture["scenes"]["TRAIN"][0]["boot_id"] = "instrumented"
        write(entry, receipt)
        maps.write_text("changed")
        rejects(lambda: device_scene(*args), "artifact SHA256 mismatch")

        sdb = Sdb(TEST_SECONDARY, "serial", "image")
        payload = "printf '%s\\n' " + "x" * 2100
        with patch("device_sdb.subprocess.run") as run:
            rejects(lambda: sdb.shell(payload), "maximum 2000")
            rejects(lambda: sdb.run("shell", payload), "maximum 2000")
            rejects(lambda: sdb.run("push", "é" * 1000, "/tmp/x"), "maximum 2000")
            run.assert_not_called()
        steps = []
        fake_tmp = root/"device-tmp"
        fake_tmp.mkdir()

        def transport(action, *args, **options):
            local = tuple(arg.replace("/tmp/orderfile-sdb.", str(fake_tmp)+"/orderfile-sdb.") for arg in args)
            if action == "push":
                source, dest = local
                assert Path(source).read_bytes() == (payload + "\n").encode()
                shutil.copyfile(source, dest)
                steps.append("push")
                return subprocess.CompletedProcess([], 0, stdout=b"")
            assert action == "shell" and len(("shell:" + args[0]).encode()) <= 2000
            steps.append(args[0])
            return subprocess.run(["sh", "-c", local[0]], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

        with patch.object(sdb, "run", side_effect=transport):
            assert sdb.script(payload) == "x" * 2100 and list(fake_tmp.iterdir()) == []
            pushed = steps.index("push")
            assert any("sha256sum -- " in line for line in steps[pushed+1:])
            assert any("/bin/sh -e " in line for line in steps[pushed+1:])
        steps.clear()
        with (patch.object(sdb, "run", side_effect=transport),
              patch.object(sdb, "file_hash", return_value="incorrect")):
            rejects(lambda: sdb.script(payload), "pushed file digest differs")
            assert "push" in steps and not any("/bin/sh -e" in line for line in steps)
            assert list(fake_tmp.iterdir()) == []

        with patch("device_sdb.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stdout=b"")
            sdb.run("root", "on")
            assert run.call_args.args[0] == ["sdb", "-s", TEST_SECONDARY, "root", "on"]
            sdb.run("disconnect", sdb.endpoint)
            assert run.call_args.args[0][-2:] == ["disconnect", TEST_SECONDARY]
            with patch.object(sdb, "verify_serial") as serial:
                sdb.connect()
                assert run.call_args.args[0] == ["sdb", "connect", TEST_SECONDARY]
                serial.assert_called_once()
        with patch.object(sdb, "shell", return_value="1000000000000bad") as shell:
            rejects(lambda: sdb.identity(), "serial 1000000000000bad at")
            assert "Serial" in shell.call_args.args[0] and "id -u" not in shell.call_args.args[0]
        with patch("device_sdb.subprocess.run") as run:
            rejects(sdb.connect, "serial 1000000000000bad at")
            rejects(lambda: sdb.run("root", "off"), "serial 1000000000000bad at")
            run.assert_not_called()

        reconnecting = Sdb(TEST_PRIMARY, "serial", "image")
        lost = subprocess.CalledProcessError(1, ["sdb", "shell"], output=b"error: target not found")
        with patch("device_sdb.subprocess.run", return_value=subprocess.CompletedProcess([], 0, stdout=b"")) as run, \
                patch.object(reconnecting, "verify_serial", side_effect=[lost, lost, lost, None]) as serial, \
                patch("device_sdb.time.sleep") as sleep:
            reconnecting.connect()
            assert serial.call_count == run.call_count == 4
            assert all(call.args[0] == ["sdb", "connect", reconnecting.endpoint] for call in run.call_args_list)
            assert [call.args for call in sleep.call_args_list] == [(10,), (10,), (10,)]

        interrupted = FakeTransport()
        interrupted.unexpected_boot = True
        rejects(lambda: device_round(interrupted, {"route": "entry"}, root/"spontaneous"), "capture; stock restored")
        assert (root/"spontaneous"/"restoration.json").is_file() and not (root/"spontaneous"/"receipt.json").exists()

        wrong = FakeTransport()
        with patch.object(wrong, "install_and_reboot", side_effect=DeviceIdentityError("wrong serial")):
            rejects(lambda: device_round(wrong, {"route": "entry"}, root/"wrong"), "wrong serial")
            assert wrong.calls == ["backup"]
        blocked_license = FakeTransport()
        with patch.object(blocked_license, "install_and_reboot", side_effect=LicenseGateError("license")):
            rejects(lambda: device_round(blocked_license, {"route": "entry"}, root/"license-block"), "license")
            assert blocked_license.calls == ["backup"]

        timed_out = FakeTransport()
        with patch.object(timed_out, "install_and_reboot", side_effect=DeviceRebootError("reboot timeout")):
            rejects(lambda: device_round(timed_out, {"route": "entry"}, root/"timeout"), "reboot timeout")
            assert timed_out.calls == ["backup"]
        gate = FakeTransport()
        with patch.object(gate, "install_and_reboot", side_effect=DeviceBootGateError("resident gate", {"boot_id": "n"})):
            rejects(lambda: device_round(gate, {"route": "entry"}, root/"failed-ready"), "resident gate")
        assert gate.calls == ["backup", "restore"] and (root/"failed-ready/restoration.json").exists()
        rebooting = Sdb(TEST_PRIMARY, "serial", "image", reboot_timeout=0)
        with patch.object(rebooting, "identity", return_value={"boot_id": "old"}), \
                patch.object(rebooting, "shell") as shell, patch.object(rebooting, "run") as scoped:
            rejects(rebooting.reboot, "SDB_REBOOT_TIMEOUT")
            shell.assert_called_once_with("systemctl --no-pager --no-block reboot", timeout=15)
            scoped.assert_called_once_with("disconnect", rebooting.endpoint, timeout=10, check=False)
        with patch("device_sdb.subprocess.run") as run:
            rejects(lambda: rebooting.run("root", "off"), "SDB_REBOOT_TIMEOUT")
            run.assert_not_called()

        for state in ("degraded", "running"):
            board = Sdb(TEST_PRIMARY, "serial", "image")
            with patch.object(board, "verify_serial"), \
                    patch.object(board, "shell", side_effect=[
                        "new\nstarting\nactive", "new\n" + state + "\ninactive",
                        "new\n" + state + "\nactive",
                        "z.service loaded failed failed Z\na.service loaded failed failed A",
                    ]) as shell, \
                    patch.object(board, "_verified_identity", return_value={"boot_id": "new"}) as mounted, \
                    patch("device_sdb.time.sleep"), patch("device_sdb.time.monotonic", return_value=4):
                ready = board.wait_ready("new", 1800, root/(state + ".log"))
                assert ready == {"boot_id": "new", "failed_units": ["a.service", "z.service"]}
                assert shell.call_count == 4 and "--failed" in shell.call_args.args[0]
                assert all("--wait" not in call.args[0] for call in shell.call_args_list)
                mounted.assert_called_once()
        board = Sdb(TEST_PRIMARY, "serial", "image")
        with patch("device_sdb.time.monotonic", return_value=1800):
            rejects(lambda: board.wait_ready("new", 1800, root/"late.log"), "SDB_READINESS_TIMEOUT")

        board = Sdb(TEST_PRIMARY, "serial", "image")
        with patch.object(board, "identity", return_value={"boot_id": "other"}), patch.object(board, "shell") as shell:
            rejects(lambda: board.reboot(expected_boot="admitted"), "expected boot admitted, observed other")
            shell.assert_not_called()
        with patch.object(board, "identity", return_value={"boot_id": "old"}), \
                patch.object(board, "shell", side_effect=["", "new"]), patch.object(board, "run"), \
                patch.object(board, "connect"), patch("device_sdb.time.sleep"), \
                patch("device_sdb.socket.create_connection", side_effect=[OSError(), nullcontext()]), \
                patch.object(board, "wait_ready", return_value={"boot_id": "new", "failed_units": ["b.service"]}) as ready:
            rejects(lambda: board.reboot(readiness_log=root/"restart.log", expected_failed=["a.service"]),
                    "failed systemd units differ")
            assert ready.call_args.args[0] == "new"

        stock = ["/usr/lib/fixture.so\t-rwxr-xr-x\t", "/usr/lib/alias.so\tlrwxrwxrwx\tfixture.so"]
        verify_package_files(stock, stock[::-1], stock, "fixture")
        rejects(lambda: verify_package_files(stock, stock[1:], stock, "fixture"), "file inventories differ")
        rejects(lambda: verify_package_files(stock, stock, stock + [stock[0]], "fixture"), "file inventories differ")

        physical = "/opt/usr" + SHADER
        stored = BytesIO()
        with tarfile.open(fileobj=stored, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for path in (POLICY, CACHE, physical, physical + "/fixture.shader"):
                member = tarfile.TarInfo(path.lstrip("/"))
                if path == physical:
                    member.type = tarfile.DIRTYPE
                else:
                    member.size = 1
                    member.pax_headers["SCHILY.xattr.security.SMACK64"] = "test"
                archive.addfile(member, None if member.isdir() else BytesIO(b"x"))
        layout = f"L\t/home\topt/usr/home\nR\t{POLICY}\t{POLICY}\tpresent\nR\t{CACHE}\t{CACHE}\tpresent\n"
        layout += f"R\t{SHADER}\t{physical}\tpresent"
        with patch.object(sdb, "shell", side_effect=[layout, b64encode(stored.getvalue()).decode()]) as shell:
            hooks, _ = snapshot_hooks(sdb)
            assert hooks["links"] == {"/home": "opt/usr/home"} and hooks["roots"][SHADER] == physical
            assert hooks["entries"][physical + "/fixture.shader"]["smack"] == {"SMACK64": "test"}
            command = shell.call_args.args[0]
            assert physical.lstrip("/") in command and f"for p in {SHADER.lstrip('/')}" not in command
        with patch.object(sdb, "shell", return_value=layout.replace(physical, "/outside/shader")):
            rejects(lambda: snapshot_hooks(sdb), "outside its approved tree")

        plan = {"hooks": list(HOOKS), "stock_rpms": {"fixture": {}},
                "training_rpms": {"fixture": {}}, "targets": {}}
        mock_board = Sdb(TEST_PRIMARY, "serial", "image")
        local_hooks = root/"hooks.tar"
        local_hooks.write_bytes(stored.getvalue())
        for mode in ("ro", "rw"):
            options = f"{mode},relatime"
            before = {"boot_id": "old", "uid": 5001, "root_mount": mode, "config_dirs": [True, True],
                      "root_mount_line": f"/dev/root / ext4 {options} 0 0", "hooks": hooks}
            after = {**before, "boot_id": "new"}
            drift = {**after, "root_mount_line": after["root_mount_line"].replace("relatime", "noatime")}
            rejects(lambda: check_mount(drift, options), "root mount options differ")
            rejects(lambda: check_device_restoration(before, drift), "root mount options differ")
            collection = Collection(mock_board, before, lambda connection: {})
            collection.paths(plan)
            collection.helper = None
            with patch.object(mock_board, "root"), patch.object(mock_board, "identity", return_value=before), \
                    patch.object(mock_board, "shell") as shell, patch.object(collection, "check_instrumented_boot"), \
                    patch.object(collection, "record_boot"), \
                    patch.object(mock_board, "reboot", return_value=after) as reboot:
                collection.install_and_reboot(plan, before, root)
                script = shell.call_args_list[0].args[0]
                assert "rpm -U --replacepkgs --replacefiles " in script
                assert ("mount -o remount,rw" in script) == (mode == "ro") and "remount,ro" not in script
                assert "--test" not in script and "--nodeps" not in script
                reboot.assert_called_once_with(options)
            events = []
            def restored_reboot(expected):
                events.append(expected)
                return after

            with patch.object(mock_board, "root"), patch.object(mock_board, "file_hash", return_value=sha(local_hooks)), \
                    patch.object(mock_board, "identity", return_value=before), \
                    patch.object(mock_board, "shell", side_effect=lambda cmd, **kwargs: events.append(cmd)), \
                    patch.object(mock_board, "reboot", side_effect=restored_reboot), \
                    patch.object(collection, "stock_state", return_value=after), \
                    patch.object(collection, "record_boot", return_value=before["boot_id"]), \
                    patch("device_sdb.restore_hooks", side_effect=lambda *args: events.append("hooks")):
                assert collection.restore_and_verify(plan, before, root) == after
                assert "rpm -U --replacepkgs --replacefiles " in events[0]
                assert ("mount -o remount,rw" in events[0]) == (mode == "ro")
                assert events.index("hooks") < events.index("sync") < events.index(options)
                assert not any("remount,ro" in line for line in events)
                assert events[-1].startswith("rm -rf -- ")
        with patch.object(mock_board, "admit", return_value=after):
            rejects(lambda: collection.record_boot(root, "training", before["boot_id"]), "observed new")
            assert collection.unexpected_boot and '"unexpected": true' in (root/"boot-steps.jsonl").read_text()

        first, second = root/"first.lock", root/"second.lock"
        with second.open("a") as owner:
            fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
            def busy():
                with device_lock(first, second):
                    raise AssertionError("both leases acquired despite contention")
            rejects(busy, "device lock busy")
            with device_lock(first):
                pass
    print("PASS device-sdb fault classification, bounded retries, rollback, reboot stop, RPM and license receipts")


if __name__ == "__main__":
    main()
