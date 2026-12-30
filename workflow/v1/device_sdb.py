"""Scoped SDB transport for a reversible headed-device collection round."""
from contextlib import contextmanager
from datetime import datetime
from hashlib import sha256
import ipaddress
import json
from pathlib import Path, PurePosixPath
import re
import shlex
import socket
import subprocess
from tempfile import TemporaryDirectory
import time
from uuid import uuid4
from zoneinfo import ZoneInfo

from device_hooks import HOOKS, restore_hooks, snapshot_hooks
from rpm_temp import rpm_args
from provenance import artifact, descriptor, need, read, sha, write

RPM_REPLACE = "rpm -U --replacepkgs --replacefiles "
RPM_FILE_FORMAT = r"[%{FILENAMES}\t%{FILEMODES:perms}\t%{FILELINKTOS}\n]"
SDB_COMMAND_LIMIT = 2000
PRIVILEGE_CHECKER = "privilege-checker-integrity.service"
PRIVILEGE_CHECKER_SIDE_EFFECT = "PRIVILEGE_CHECKER_INSTALL_SIDE_EFFECT"
ENTRY_RUNTIME = "/usr/lib/liborderfile-entry.so"
OLD_ENTRY_NAMES = ("%955.entry", "%970.entry")
SYSTEMD_COMMANDS = {"systemctl", "journalctl"}


def normalize_shell_output(value):
    return value.replace("\r\n", "\n")


def pager_safe(script):
    """Require explicit non-interactive systemd queries, including staged scripts."""
    if not any(name in script for name in SYSTEMD_COMMANDS):
        return script
    lexer = shlex.shlex(script, posix=True, punctuation_chars=";&|()<>\n")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    command = []
    for token in (*lexer, ";"):
        if token and all(char in ";&|()<>\n" for char in token):
            for index, word in enumerate(command):
                if word.rsplit("/", 1)[-1] in SYSTEMD_COMMANDS:
                    need("--no-pager" in command[index + 1:], f"{word} requires --no-pager")
            command.clear()
        else:
            command.append(token)
    return script

class DeviceIdentityError(ValueError):
    pass


class DeviceRebootError(DeviceIdentityError):
    pass


class DeviceUnexpectedBoot(ValueError):
    pass


class SdbCommandTooLong(ValueError):
    pass


class SdbTransportError(ValueError):
    pass


class SdbCommandError(ValueError):
    pass


class SdbMutationError(ValueError):
    """The effects of a lost write receipt cannot be safely replayed."""


class DeviceBootGateError(ValueError):
    """A known new boot failed admission and can be restored."""

    def __init__(self, reason, state):
        super().__init__(reason)
        self.state = state


class DeviceCheckError(ValueError):
    """A checker failed to obtain or parse evidence."""


class ProfileRootOffError(DeviceCheckError):
    """An audit window could not prove the return to the SDK account."""

    def __init__(self, reason, receipt):
        super().__init__(reason)
        self.receipt = receipt


class DeviceTargetError(ValueError):
    """Device evidence failed an admission or training gate."""


@contextmanager
def checking(operation):
    try:
        yield
    except (DeviceIdentityError, DeviceUnexpectedBoot, DeviceBootGateError, DeviceTargetError,
            SdbMutationError, ProfileRootOffError):
        raise
    except (ValueError, KeyError, IndexError, OSError, subprocess.SubprocessError) as error:
        raise DeviceCheckError(f"{operation}: {error}") from error


def checked_path(value, prefix):
    path = PurePosixPath(value)
    need(path.is_absolute() and ".." not in path.parts and path.as_posix() == value
         and path.is_relative_to(prefix) and path != PurePosixPath(prefix), "unsafe device path")
    return value


def mount_options(line):
    fields = line.split()
    need(len(fields) == 6 and fields[1] == "/", "incomplete root mount record")
    options = fields[3].split(",")
    need(options[0] in ("ro", "rw") and len({"ro", "rw"}.intersection(options)) == 1,
         "invalid root mount mode")
    return fields[3]


def check_mount(identity, expected):
    actual = mount_options(identity["root_mount_line"])
    need(actual == expected and identity["root_mount"] == actual.partition(",")[0],
         f"root mount options differ: expected {expected}, observed {actual}")


def failed_unit_policy(expected, observed, *, allow_privilege_checker=False):
    if observed == expected:
        return "BASELINE"
    if allow_privilege_checker and expected == [] and observed == [PRIVILEGE_CHECKER]:
        return PRIVILEGE_CHECKER_SIDE_EFFECT
    raise ValueError(f"failed systemd units differ: expected {expected}, observed {observed}")


def resident_apps(sdb, apps, *, deadline=None):
    running = sdb.read("app_launcher -S", deadline=deadline)
    return {app: [int(pid) for pid in re.findall(rf"(?m)^\s*{re.escape(app)} \((\d+)\)\s*$", running)]
            for app in apps}


def smack_access(output):
    values = re.findall(r'\baccess="([^"]*)"', output)
    need(len(values) == 1, "incomplete SMACK access label")
    return values[0]


def smack_denials(lines, directory):
    objects = {"liborderfile-entry.so", PurePosixPath(directory).name}
    application_system = []
    sdk = []
    for line in lines:
        if not re.search(r"\b(?:denied|denial|reject(?:ed)?|blocked)\b", line, re.I):
            continue
        try:
            fields = [token.partition("=") for token in shlex.split(line)]
        except ValueError:
            # A malformed matching audit record cannot be attributed to the SDK safely.
            if any(name in line for name in objects):
                application_system.append(line)
            continue
        if not any(objects.intersection(PurePosixPath(value).parts)
                   for key, _, value in fields if key in ("object", "path", "name")):
            continue
        subjects = [value for key, _, value in fields if key == "subject"]
        (sdk if subjects == ["User::Shell"] else application_system).append(line)
    return application_system, sdk


def profile_names(output, route):
    rows = []
    with checking("parse profile directory listing"):
        for line in output.splitlines():
            kind, name = line.split("\t")
            need(kind in ("f", "o") and name and "/" not in name,
                 "unexpected profile directory entry")
            rows.append((kind, name))
        need(len({name for _, name in rows}) == len(rows), "duplicate profile directory entry")
    pattern = r"[0-9]+\.entry" if route == "entry" else r"[0-9a-f]{40}-[0-9]+\.profraw"
    matching = sorted(name for kind, name in rows if kind == "f" and re.fullmatch(pattern, name))
    wrong = sorted(name for _, name in rows if name.startswith("%"))
    return {"files": sorted(name for _, name in rows), "matching": matching, "percent_prefixed": wrong}


def profile_listing_command(directory):
    q = shlex.quote(directory)
    return (f"test -d {q}; test ! -L {q}; "
            f"found=$(find {q} -mindepth 1 -maxdepth 1 -print); "
            '[ -n "$found" ] || exit 0; printf \'%s\\n\' "$found" | '
            "while IFS= read -r path; do "
            'case "$path" in ' + q + '/*) ;; *) exit 1;; esac; '
            'kind=o; if [ -f "$path" ] && [ ! -L "$path" ]; then kind=f; fi; '
            'printf \'%s\\t%s\\n\' "$kind" "${path##*/}"; done')


class Sdb:
    """Send only endpoint-scoped commands, including an explicit scoped disconnect."""

    def __init__(self, endpoint, serial, image, executable="sdb", reboot_timeout=1800, *, rpm_tmpdir=None):
        host, port = endpoint.rsplit(":", 1)
        need(ipaddress.ip_address(host).version == 4 and port.isdecimal()
             and 0 < int(port) < 65536, "invalid explicit SDB endpoint")
        self.addr = host, int(port)
        self.endpoint = endpoint
        self.serial = serial
        self.image = image
        self.executable = executable
        self.reboot_timeout = reboot_timeout
        self._identity_error = None
        self.retry_log = None
        if rpm_tmpdir is not None:
            need(re.fullmatch(r"/[A-Za-z0-9_./-]+", rpm_tmpdir) and ".." not in Path(rpm_tmpdir).parts,
                 "invalid device RPM temporary directory")
        self.rpm_tmpdir = rpm_tmpdir

    def rpm_environment(self, script):
        modes = re.findall(r"(?<![\w./-])rpm\s+(-[^\s;&|()<>]+)", script)
        if all(re.fullmatch(r"-(?:q|V)[A-Za-z]*|--(?:query|verify|querytags|eval|showrc|version|help)", mode)
               for mode in modes):
            return script
        folder = shlex.quote(self.rpm_tmpdir or "<RPM default>")
        directory_checks = (f"elif ! test -d {folder}; then check='test -d'; "
                            f"elif ! test -w {folder}; then check='test -w'; " if self.rpm_tmpdir else "")
        run_rpm = (f'TMPDIR={folder} command rpm --define "_tmppath {folder}" "$@"'
                   if self.rpm_tmpdir else 'command rpm "$@"')
        return f"""rpm() (
    for mode in "$@"; do
        case "$mode" in
            -[vh]*)
                short=${{mode#-}}
                while :; do
                    case "$short" in [vh]*) short=${{short#?}} ;; *) break ;; esac
                done
                mode=-$short
                ;;
        esac
        case "$mode" in
            --|-q*|-V*|--query|--verify|--eval|--showrc|--querytags) break ;;
            -U*|-i*|-e*|-F*|--install|--install=*|--upgrade|--upgrade=*|--erase|--erase=*|--freshen|--freshen=*|--reinstall|--reinstall=*|--restore|--restore=*|--setperms|--setugids|--setcaps|--initdb|--rebuilddb|--import)
                uid=$(id -u) || uid=unknown
                check=
                if test "$uid" != 0; then check='root window (UID 0)'; {directory_checks}fi
                if test -n "$check"; then
                    printf 'rpm %s refused: rpm_tmpdir=%s uid=%s failed check: %s\n' "$mode" {folder} "$uid" "$check" >&2
                    return 1
                fi
                {run_rpm}
                return
                ;;
        esac
    done
    command rpm "$@"
);
""" + script

    def require_active(self):
        if self._identity_error is not None:
            raise self._identity_error

    def run(self, *args, timeout=80, check=True):
        self.require_active()
        request = "shell:" + " ".join(args[1:]) if args[0] == "shell" else shlex.join(args)
        self.check_length(request)
        return subprocess.run([self.executable, "-s", self.endpoint, *args],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=timeout, check=check, close_fds=True)

    @staticmethod
    def remaining(deadline, maximum):
        if deadline is None:
            return maximum
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("SDB reboot deadline elapsed")
        return min(maximum, remaining)

    def retry_event(self, kind, operation, attempt, result, reason=None):
        if self.retry_log is not None:
            event = {"kind": kind, "operation": operation, "attempt": attempt, "result": result}
            if reason:
                event["reason"] = str(reason)
            with self.retry_log.open("a") as stream:
                stream.write(json.dumps(event) + "\n")

    def connect(self, *, deadline=None, retries=3):
        self.require_active()
        for attempt in range(retries + 1):
            try:
                connected = subprocess.run([self.executable, "connect", self.endpoint], stdout=subprocess.PIPE,
                                           stderr=subprocess.STDOUT, timeout=self.remaining(deadline, 30), check=True, close_fds=True)
                need(b"target not found" not in connected.stdout.lower(), "target not found")
                self.verify_serial(timeout=self.remaining(deadline, 80))
            except DeviceIdentityError:
                raise
            except (ValueError, subprocess.SubprocessError) as error:
                output = error.stdout if isinstance(error, subprocess.CalledProcessError) else None
                reason = output.decode(errors="replace") if output else str(error)
                if not (isinstance(error, (SdbTransportError, subprocess.SubprocessError))
                        or re.search(r"target\s+not\s+found", reason, re.I)):
                    raise
                if attempt == retries:
                    if attempt:
                        self.retry_event("connect", "sdb connect and serial", attempt, "TRANSPORT_ERROR", reason)
                    raise SdbTransportError(reason) from error
                self.retry_event("connect", "sdb connect and serial", attempt + 1, "RETRY", reason)
                if self.remaining(deadline, 10) < 10:
                    raise TimeoutError("insufficient time for the next SDB reconnect") from error
                time.sleep(10)
            else:
                if attempt:
                    self.retry_event("connect", "sdb connect and serial", attempt, "PASS")
                return

    @staticmethod
    def check_length(request):
        length = len(request.encode("utf-8"))
        if length > SDB_COMMAND_LIMIT:
            raise SdbCommandTooLong(f"SDB command is {length} bytes, maximum {SDB_COMMAND_LIMIT}")

    @staticmethod
    def wrap_shell(script, marker):
        # A shell transport may exit successfully after a command received a nonzero status.
        return "(set -e; " + script + "\n); printf '\\n" + marker + "%s\\n' \"$?\""

    @classmethod
    def shell_size(cls, script):
        return len(("shell:" + cls.wrap_shell(script, "__OF_" + "0" * 32 + "__")).encode("utf-8"))

    def shell(self, script, timeout=80):
        pager_safe(script)
        marker = "__OF_" + uuid4().hex + "__"
        command = self.wrap_shell(self.rpm_environment(script), marker)
        self.check_length("shell:" + command)
        try:
            result = self.run("shell", command, timeout=timeout, check=False)
            output = normalize_shell_output(result.stdout.decode(errors="replace"))
        except subprocess.TimeoutExpired as error:
            raise SdbTransportError("device shell timed out without a completion marker") from error
        body, sep, rc = output.rpartition(marker)
        if not sep or not re.fullmatch(r"\d+", rc.strip()):
            raise SdbTransportError(f"device shell completion marker missing or incomplete (SDB {result.returncode}): "
                                    + output[-600:].strip())
        if rc.strip() != "0":
            raise SdbCommandError(f"device command exit {rc.strip()}: " + body[-600:].strip())
        return body.rstrip("\r\n")

    def retry_read(self, action, operation, *, deadline=None):
        try:
            return action()
        except SdbTransportError as error:
            last = error
        for attempt in range(1, 4):
            self.retry_event("read", operation, attempt, "RETRY", last)
            try:
                self.connect(deadline=deadline, retries=0)
                value = action()
            except SdbTransportError as error:
                last = error
                self.retry_event("read", operation, attempt, "TRANSPORT_ERROR", error)
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                self.retry_event("read", operation, attempt, "STOP", error)
                raise
            else:
                self.retry_event("read", operation, attempt, "PASS")
                return value
        raise last

    def read(self, script, timeout=80, *, deadline=None):
        if self.shell_size(script) > SDB_COMMAND_LIMIT:
            return self.script(script, timeout, read_only=True)
        return self.retry_read(lambda: self.shell(script, timeout=self.remaining(deadline, timeout)),
                               script, deadline=deadline)

    def mutate(self, action, probe, operation):
        """Resolve a lost write receipt by checking its effects before any replay."""
        for attempt in (0, 1):
            try:
                value = action()
            except SdbTransportError as error:
                self.retry_event("write", operation, attempt, "TRANSPORT_ERROR", error)
                try:
                    self.connect()
                    status, evidence = probe()
                except DeviceIdentityError:
                    raise
                except (ValueError, OSError, subprocess.SubprocessError) as probe_error:
                    self.retry_event("write", operation, attempt, "UNVERIFIED", probe_error)
                    raise SdbMutationError(f"{operation}: could not verify device state: {probe_error}") from probe_error
                self.retry_event("write", operation, attempt, status, evidence)
                if status == "APPLIED":
                    return evidence
                if status == "UNCHANGED" and attempt == 0:
                    self.retry_event("write", operation, 1, "RETRY")
                    continue
                raise SdbMutationError(f"{operation}: {status}: {evidence}") from error
            if attempt:
                self.retry_event("write", operation, attempt, "PASS")
            return value

    def exists(self, path):
        path = shlex.quote(path)
        result = self.read(f"if [ -e {path} ] || [ -L {path} ]; then printf yes; fi")
        need(result in ("", "yes"), "unexpected device path status")
        return result == "yes"

    def change(self, script, inspect, expected, operation, *, timeout=80):
        before = inspect()

        def probe():
            after = inspect()
            status = "APPLIED" if after == expected else "UNCHANGED" if after == before else "PARTIAL"
            return status, f"readback of {operation}: {after!r}"[:600]

        return self.mutate(lambda: self.script(script, timeout=timeout), probe, operation)

    def remove(self, path, *, directory=False, recursive=False):
        q = shlex.quote(path)
        command = ("rmdir -- " if directory else "rm -rf -- " if recursive else "rm -f -- ") + q

        def inspect():
            rows = self.read(f"if [ -e {q} ] || [ -L {q} ]; then find {q} -print; fi")
            return tuple(sorted(rows.splitlines()))

        if self.exists(path):
            self.change(command, inspect, (), "remove " + path)

    def script(self, script, timeout=80, *, read_only=False):
        """Run a shell script, staging and verifying it if it exceeds the SDB request limit."""
        pager_safe(script)
        if self.shell_size(self.rpm_environment(script)) <= SDB_COMMAND_LIMIT:
            execute = self.read if read_only else self.shell
            return execute(script, timeout=timeout)
        with TemporaryDirectory(prefix="orderfile-sdb-") as temporary:
            source = Path(temporary)/"run.sh"
            source.write_bytes(self.rpm_environment(script).encode("utf-8") + b"\n")
            folder = "/tmp/orderfile-sdb." + uuid4().hex
            target = folder + "/run.sh"
            def mode():
                return self.read(f"if [ -e {folder} ] || [ -L {folder} ]; then "
                                 f"test -d {folder}; test ! -L {folder}; stat -c %a {folder}; fi")

            need(not self.exists(folder), "SDB temporary directory already exists")
            self.change("mkdir -m 0700 -- " + folder, mode, "700", "create SDB script directory")
            try:
                self.put(source, target)
                execute = self.read if read_only else self.shell
                return execute("/bin/sh -e " + target, timeout=timeout)
            finally:
                self.remove(target)
                self.remove(folder, directory=True)

    def verify_serial(self, *, timeout=80):
        received = self.shell("awk '/^Serial[[:space:]]*:/{print $3}' /proc/cpuinfo", timeout=timeout).splitlines()
        if received != [self.serial]:
            observed = ", ".join(received) if received else "no serial"
            when = datetime.now(ZoneInfo("America/Los_Angeles")).isoformat(timespec="seconds")
            self._identity_error = DeviceIdentityError(
                f"{self.endpoint} serial {observed} at {when}; expected {self.serial}"
            )
            raise self._identity_error

    def identity(self):
        self.retry_read(self.verify_serial, "read board serial")
        return self._verified_identity()

    def admit(self):
        return self.identity()

    def _verified_identity(self, *, timeout=80, deadline=None):
        fields = self.read(
            "id -u; "
            "sed -n 's/^BUILD_ID=//p' /etc/os-release; cat /proc/sys/kernel/random/boot_id; "
            "awk '$2==\"/\"{print}' /proc/mounts",
            timeout=timeout, deadline=deadline,
        ).splitlines()
        need(len(fields) == 4, "incomplete device identity")
        if fields[1] != self.image:
            raise DeviceIdentityError("device identity differs")
        options = mount_options(fields[3])
        return {"uid": int(fields[0]), "serial": self.serial, "image": fields[1], "boot_id": fields[2],
                "root_mount": options.partition(",")[0], "root_mount_line": fields[3]}

    def root(self, enabled):
        expected = 0 if enabled else 5001
        before = self.identity()["uid"]
        if before != expected:
            def probe():
                uid = self.identity()["uid"]
                return ("APPLIED" if uid == expected else "UNCHANGED" if uid == before else "PARTIAL",
                        f"SDB UID {uid}")

            self.mutate(lambda: self.native("root", "on" if enabled else "off"), probe, f"switch SDB UID to {expected}")
            need(self.identity()["uid"] == expected, "SDB account did not switch")

    @contextmanager
    def elevated(self):
        try:
            self.root(True)
            yield
        finally:
            if self._identity_error is None:
                self.root(False)

    def failed_units(self, *, timeout=80, deadline=None):
        output = self.read("LC_ALL=C systemctl --failed --plain --no-legend --no-pager",
                           timeout=timeout, deadline=deadline)
        return sorted({line.split()[0] for line in output.splitlines() if line.strip()})

    def wait_ready(self, boot_id, deadline, log, *, recoverable=False):
        """Complete boot admission before observing the root mount."""
        command = ("cat /proc/sys/kernel/random/boot_id; "
                   "systemctl --no-pager is-system-running || :; "
                   "systemctl --no-pager is-active display-manager.service || :")

        def reject(reason):
            if recoverable:
                observed = self.identity()
                if observed["boot_id"] != boot_id:
                    raise DeviceUnexpectedBoot(f"expected reboot {boot_id}, observed {observed['boot_id']}")
                raise DeviceBootGateError(reason, observed)
            self._stop_reboot(reason)

        with log.open("a") as stream:
            while time.monotonic() < deadline:
                try:
                    self.retry_read(lambda: self.verify_serial(timeout=self.remaining(deadline, 15)),
                                    "read serial during readiness", deadline=deadline)
                    output = self.read(command, timeout=15, deadline=deadline)
                except DeviceIdentityError:
                    raise
                except SdbTransportError as error:
                    stream.write(f"{datetime.now().isoformat()}\t{error}\n")
                    reject(str(error))
                else:
                    rows = output.splitlines()
                    stream.write(f"{datetime.now().isoformat()}\t{rows!r}\n")
                    if rows and rows[0] != boot_id:
                        raise DeviceUnexpectedBoot(f"waiting for readiness: expected boot {boot_id}, observed {rows[0]}")
                    if len(rows) == 3 and rows[1] in ("running", "degraded") and rows[2] == "active":
                        break
                stream.flush()
                time.sleep(max(0, min(5, deadline - time.monotonic())))
            else:
                reject("SDB_READINESS_TIMEOUT: system or display manager not ready within the reboot window")
        try:
            units = self.failed_units(timeout=15, deadline=deadline)
            state = self._verified_identity(timeout=80, deadline=deadline)
        except TimeoutError as error:
            reject(str(error))
        if state["boot_id"] != boot_id:
            raise DeviceUnexpectedBoot(f"after readiness: expected boot {boot_id}, observed {state['boot_id']}")
        return {**state, "failed_units": units}

    def reboot(self, expected_mount=None, *, readiness_log=None, expected_failed=None, expected_boot=None,
               allow_privilege_checker=False, recoverable=False):
        old = self.identity()["boot_id"]
        if expected_boot is not None and old != expected_boot:
            raise DeviceUnexpectedBoot(f"before reboot: expected boot {expected_boot}, observed {old}")
        deadline = time.monotonic() + self.reboot_timeout
        request_error = ""
        for attempt in (0, 1):
            try:
                self.shell("systemctl --no-pager --no-block reboot", timeout=15)
            except SdbTransportError as error:
                request_error = str(error)
                self.retry_event("write", "reboot", attempt, "TRANSPORT_ERROR", error)
                # A missing target establishes that this request was rejected before dispatch.
                if attempt == 0 and "target not found" in request_error.lower():
                    self.connect(deadline=deadline)
                    current = self._verified_identity(timeout=15, deadline=deadline)
                    jobs = self.read("systemctl list-jobs --no-pager --no-legend", timeout=15, deadline=deadline)
                    if current["boot_id"] == old and not re.search(r"(reboot|shutdown|poweroff|halt)\.target", jobs):
                        self.retry_event("write", "reboot", 1, "RETRY", "same boot and no shutdown job")
                        continue
            else:
                if attempt:
                    self.retry_event("write", "reboot", 1, "PASS")
            break
        try:
            self.run("disconnect", self.endpoint, timeout=10, check=False)
        except (OSError, subprocess.SubprocessError) as error:
            request_error = request_error or str(error)
        went_down = False
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(self.addr, timeout=self.remaining(deadline, 2)):
                    pass
            except OSError:
                went_down = True
            else:
                if went_down:
                    try:
                        self.connect(deadline=deadline)
                        current = self.read("cat /proc/sys/kernel/random/boot_id", timeout=15, deadline=deadline)
                    except DeviceIdentityError:
                        raise
                    except (SdbTransportError, OSError, subprocess.SubprocessError):
                        pass
                    else:
                        if current != old:
                            state = (self.wait_ready(current, deadline, readiness_log, recoverable=recoverable)
                                     if readiness_log
                                     else self._verified_identity(timeout=80, deadline=deadline))
                            if readiness_log:
                                write(readiness_log.with_suffix(".json"), state)
                            try:
                                if expected_mount is not None:
                                    check_mount(state, expected_mount)
                                if expected_failed is not None:
                                    state["failed_unit_policy"] = failed_unit_policy(
                                        expected_failed, state["failed_units"],
                                        allow_privilege_checker=allow_privilege_checker)
                            except ValueError as error:
                                if recoverable:
                                    raise DeviceBootGateError(str(error), state) from error
                                self._stop_reboot(str(error))
                            if readiness_log:
                                write(readiness_log.with_suffix(".json"), state)
                            if request_error:
                                self.retry_event("write", "reboot", 0, "APPLIED", current)
                            return state
            time.sleep(max(0, min(3, deadline - time.monotonic())))
        detail = ("; reboot request: " + request_error) if request_error else ""
        if request_error:
            self.retry_event("write", "reboot", 0, "UNVERIFIED", "no admitted new boot within the reboot window")
        self._stop_reboot("SDB_REBOOT_TIMEOUT: no verified new boot within 30 minutes" + detail)

    def _stop_reboot(self, reason):
        self._identity_error = DeviceRebootError(reason)
        raise self._identity_error

    def native(self, *args, timeout=80):
        try:
            result = self.run(*args, timeout=timeout, check=False)
        except subprocess.TimeoutExpired as error:
            raise SdbTransportError(f"sdb {args[0]} timed out") from error
        if result.returncode:
            raise SdbTransportError(f"sdb {args[0]} exit {result.returncode}: "
                                    + result.stdout.decode(errors="replace").strip()[-600:])
        return result

    def put(self, path, device):
        expected = sha(path)

        def probe():
            if not self.exists(device):
                return "UNCHANGED", "no destination file"
            if self.file_hash(device) == expected:
                return "APPLIED", "destination hash matches"
            return "PARTIAL", "destination exists with a different hash"

        self.mutate(lambda: self.native("push", str(path), device, timeout=180), probe, "push " + device)
        need(self.file_hash(device) == expected, "pushed file digest differs")

    def pull(self, device, folder):
        local = folder / PurePosixPath(device).name
        need(not local.exists() and not local.is_symlink(), "device pull output already exists")
        self.retry_read(lambda: self.native("pull", device, str(local), timeout=180), "pull " + device)
        need(local.is_file() and self.file_hash(device) == sha(local), "pulled file digest differs")
        return local

    def file_hash(self, path):
        return self.read("sha256sum -- " + shlex.quote(path)).split()[0]


class Collection:
    """DALi installation, training, and rollback using pinned stock/training RPMs."""

    def __init__(self, sdb, clean_stock, stock_reader, license_cleanup=None, privilege_proof=None):
        self.sdb = sdb
        self.clean_stock = clean_stock
        self.stock_reader = stock_reader
        self.license_cleanup = license_cleanup
        self.privilege_proof = privilege_proof
        self.expected_stock_boot = None
        self.unexpected_boot = False

    def record_boot(self, folder, step, expected=None, *, restore=False):
        observed = self.sdb.admit()
        changed = expected is not None and observed["boot_id"] != expected
        with (folder/"boot-steps.jsonl").open("a") as log:
            log.write(json.dumps({"step": step, "boot_id": observed["boot_id"],
                                  "expected": expected, "unexpected": changed}) + "\n")
        if changed:
            self.unexpected_boot = True
            if not restore:
                raise DeviceUnexpectedBoot(f"{step}: expected boot {expected}, observed {observed['boot_id']}")
        return observed["boot_id"]

    def paths(self, plan, base=None):
        self.targets = plan["targets"]
        for item in self.targets.values():
            checked_path(item["path"], "/usr/lib")
        need(tuple(plan["hooks"]) == HOOKS, "DALi hook inventory is incomplete")
        self.base = base or "/opt/orderfile-dali-" + uuid4().hex
        need(re.fullmatch(r"/opt/orderfile-dali-[0-9a-f]{32}", self.base), "invalid device recovery directory")
        self.profiles = self.base + "-profiles"
        name = "90-" + PurePosixPath(self.base).name + ".conf"
        self.config = ["/etc/systemd/" + scope + ".conf.d/" + name for scope in ("system", "user")]
        self.rpm_names = sorted(plan["stock_rpms"])
        need(self.rpm_names and self.rpm_names == sorted(plan["training_rpms"])
             and all(re.fullmatch(r"[a-zA-Z0-9_.+-]+", n) for n in self.rpm_names),
             "stock and training RPM package scope differs")

    def stock_state(self):
        state = self.stock_reader(self.sdb)
        check_mount(state, self.expected_mount())
        if isinstance(state["apps"], dict):
            state["resident_app_pid_counts"] = {name: len(pids) for name, pids in state["apps"].items()}
        state["apps"] = sorted(state["apps"])
        state["config_dirs"] = [
            bool(self.sdb.read("if [ -d " + shlex.quote(str(PurePosixPath(p).parent)) + " ]; then printf yes; fi"))
            for p in self.config
        ]
        for path in self.config:
            self.sdb.read("test ! -e " + shlex.quote(path) + " && test ! -L " + shlex.quote(path))
        return state

    def expected_mount(self):
        return mount_options(self.clean_stock["root_mount_line"])

    def prove_failed_units(self, folder, phase, state):
        verified = self.privilege_proof(self, folder, phase, state)
        return {**state, "failed_unit_policy": verified["status"], "privilege_checker": verified}

    def training_units(self, units, *, allow_legacy):
        if self.privilege_proof is not None:
            receipt = self.training_privilege_proof
            need(receipt["failed_units"] == units, "failed units changed after direct boot proof")
            return receipt["status"]
        return failed_unit_policy(self.clean_stock.get("failed_units"), units,
                                  allow_privilege_checker=allow_legacy)

    def reboot(self, folder, phase, expected_boot):
        if self.privilege_proof is not None:
            state = self.sdb.reboot(self.expected_mount(), readiness_log=folder/(phase + "-readiness.txt"),
                                    expected_boot=expected_boot, recoverable=phase == "instrumented")
            self.sdb.root(False)
            try:
                state = self.prove_failed_units(folder, phase, state)
            except DeviceTargetError as error:
                raise DeviceBootGateError(str(error), state) from error
            write(folder/(phase + "-readiness.json"), state)
            return state
        if "failed_units" not in self.clean_stock:
            return self.sdb.reboot(self.expected_mount())
        return self.sdb.reboot(self.expected_mount(), readiness_log=folder/(phase + "-readiness.txt"),
                               expected_failed=self.clean_stock["failed_units"], expected_boot=expected_boot,
                               allow_privilege_checker=phase == "instrumented" and self.license_cleanup is not None,
                               recoverable=phase == "instrumented" and self.license_cleanup is not None)

    def write_prefix(self):
        identity = self.sdb.identity()
        expected = self.expected_mount()
        if expected.partition(",")[0] == "ro":
            if identity["root_mount"] == "rw":
                # A failed install can leave the admitted ro boot temporarily writable.
                check_mount(identity, "rw" + expected.removeprefix("ro"))
                return ""
            check_mount(identity, expected)
            return "mount -o remount,rw /; "
        check_mount(identity, expected)
        return ""

    def check_instrumented_boot(self, folder, *, deadline=None):
        with checking("read instrumented boot state"):
            state = self.stock_reader(self.sdb)
        check_mount(state, self.expected_mount())
        if state["boot_id"] != self.training_boot:
            raise DeviceUnexpectedBoot(f"instrumented audit: expected boot {self.training_boot}, "
                                       f"observed {state['boot_id']}")
        expected = {
            item["path"]: [item["training_sha256"], self.clean_stock["elf"][item["path"]][1]]
            for item in self.targets.values()
        }
        after = self.training_units(state.get("failed_units"), allow_legacy=self.license_cleanup is not None)
        state["failed_unit_policy"] = (PRIVILEGE_CHECKER_SIDE_EFFECT if after == PRIVILEGE_CHECKER_SIDE_EFFECT
                                       else getattr(self, "training_failed_policy", after))
        self.training_failed_policy = state["failed_unit_policy"]
        write(folder/"instrumented-boot.json", state)
        checks = {"ELF hashes and SMACK": state["elf"] == expected,
                  "RPM verification": state["rpm_verify"] == self.clean_stock["rpm_verify"],
                  "package identities": not state["nevra_missing"]}
        differences = [key for key, value in checks.items() if not value]
        if differences:
            self.reject_instrumented("instrumented reboot differs from expected state: " + ", ".join(differences), state)
        required = sorted(self.clean_stock["apps"])
        apps = state["apps"]
        while set(apps) == set(required) and any(not pids for pids in apps.values()):
            if deadline is None or time.monotonic() >= deadline:
                break
            time.sleep(min(5, max(0, deadline - time.monotonic())))
            if time.monotonic() >= deadline:
                break
            try:
                old = self.sdb.read("cat /proc/sys/kernel/random/boot_id", timeout=15, deadline=deadline)
                if old != self.training_boot:
                    raise DeviceUnexpectedBoot(f"resident startup: expected boot {self.training_boot}, observed {old}")
                apps = resident_apps(self.sdb, required, deadline=deadline)
            except TimeoutError:
                break
            with (folder/"resident-startup.jsonl").open("a") as stream:
                stream.write(json.dumps({"time": datetime.now().isoformat(), "boot_id": old, "apps": apps}) + "\n")
        if set(apps) != set(required) or any(len(pids) != 1 for pids in apps.values()):
            state["apps"] = apps
            write(folder/"instrumented-boot.json", state)
            missing = [app for app in required if len(apps.get(app, [])) != 1]
            self.reject_instrumented("instrumented reboot differs from expected state: resident apps "
                                     + ", ".join(missing), state)
        if apps != state["apps"]:
            latest = self.sdb.read("cat /proc/sys/kernel/random/boot_id", timeout=15, deadline=deadline)
            if latest != self.training_boot:
                raise DeviceUnexpectedBoot(f"resident startup: expected boot {self.training_boot}, observed {latest}")
            state["failed_units"] = self.sdb.failed_units(timeout=15, deadline=deadline)
            after = self.training_units(state["failed_units"], allow_legacy=self.license_cleanup is not None)
            if after == PRIVILEGE_CHECKER_SIDE_EFFECT:
                self.training_failed_policy = after
            state["failed_unit_policy"] = self.training_failed_policy
            state["apps"] = apps
            write(folder/"instrumented-boot.json", state)
        return state

    def reject_instrumented(self, reason, state):
        if self.license_cleanup is not None:
            raise DeviceBootGateError(reason, state)
        self.sdb._stop_reboot(reason)

    def verify_package_files(self, plan, folder):
        stock, training = ({name: artifact(folder, ref) for name, ref in plan[key].items()}
                           for key in ("stock_rpms", "training_rpms"))
        inventories = rpm_file_inventories(self.sdb, stock, training)
        check_rpm_replacement(inventories, stock, "device deployment")
        write(folder/"rpm-file-inventory.json", {name: items["installed"] for name, items in inventories.items()})

    def hook_backup_path(self, folder):
        return folder/"hooks.tar"

    def admit_and_backup(self, plan, folder, *, release=False):
        self.sdb.connect()
        self.paths(plan)
        need(plan["baseline_verified"] and plan["route"] in ("entry", "temporal"),
             "device round requires verified stock-equivalent Baseline")
        self.helper = plan.get("entry_runtime_rpm")
        need(bool(self.helper) == (plan["route"] == "entry" and not release), "wrong entry runtime package scope")
        before = self.stock_state()
        if self.expected_stock_boot is not None:
            need(before["boot_id"] == self.expected_stock_boot, "unexpected stock boot before device installation")
        excluded = {"archive", "boot_id", "apps"}
        if self.privilege_proof is not None:
            before = self.prove_failed_units(folder, "stock-before", before)
            excluded.add("failed_units")
        comparison = {key: before[key] for key in self.clean_stock if key not in excluded}
        reference = {key: self.clean_stock[key] for key in comparison}
        need(comparison == reference and before["apps"] == sorted(self.clean_stock["apps"]),
             "current device differs from the clean stock baseline")
        self.verify_package_files(plan, folder)
        hooks, archive = snapshot_hooks(self.sdb)
        need(hooks == before["hooks"], "hooks changed while backing up")
        backup = self.hook_backup_path(folder)
        backup.parent.mkdir(parents=True, exist_ok=True)
        backup.write_bytes(archive)
        with self.sdb.elevated():
            if self.helper:
                self.sdb.read("if rpm -q orderfile-entry-runtime >/dev/null 2>&1 "
                               "|| rpm -qf /usr/lib/liborderfile-entry.so >/dev/null 2>&1 "
                               "|| [ -e /usr/lib/liborderfile-entry.so ] || [ -L /usr/lib/liborderfile-entry.so ]; "
                               "then exit 1; fi")
            command = "umask 077; mkdir -- " + self.base
            if self.license_cleanup is None:
                self.sdb.shell(command)
            else:
                def directory_state():
                    return self.sdb.read(f"if [ -e {self.base} ] || [ -L {self.base} ]; then "
                                         f"test -d {self.base}; test ! -L {self.base}; stat -c %a {self.base}; fi")

                need(not self.sdb.exists(self.base), "recovery directory already exists")
                self.sdb.change(command, directory_state, "700", "create device recovery directory")
            write(folder/"device-recovery.json", {"directory": self.base, "hooks": descriptor(backup)})
            try:
                self.sdb.put(backup, self.base + "/hooks.tar")
                for name in self.rpm_names:
                    for arm in ("stock", "training"):
                        ref = plan[arm + "_rpms"][name]
                        rpm = artifact(folder, ref)
                        staged = self.base + f"/{arm}-{name}.rpm"
                        self.sdb.put(rpm, staged)
                        need(self.sdb.file_hash(staged) == ref["sha256"], f"staged {arm} RPM differs from its plan")
                if self.helper:
                    staged = self.base + "/entry-runtime.rpm"
                    self.sdb.put(artifact(folder, self.helper), staged)
                    need(self.sdb.file_hash(staged) == self.helper["sha256"], "staged Entry helper differs from its plan")
            except (DeviceIdentityError, SdbMutationError):
                raise
            except (OSError, ValueError, subprocess.SubprocessError):
                self.sdb.remove(self.base, recursive=True)
                raise
        self.record_boot(folder, "stock backup", before["boot_id"])
        return before

    def install_rpms(self, prep, rpms, folder, phase, boot):
        if self.license_cleanup is None:
            return self.sdb.script(prep + RPM_REPLACE + rpms, timeout=180)
        if prep:
            profiles = shlex.quote(self.profiles)

            def inspect():
                current = self.sdb.identity()
                need(current["boot_id"] == boot, "boot changed during installation preparation")
                return (current["root_mount"],
                        self.sdb.read(f"if [ -d {profiles} ] && [ ! -L {profiles} ]; then "
                                      f"stat -c %a {profiles}; chsmack {profiles}; fi"))

            before = inspect()

            def probe():
                mode, contents = inspect()
                ready = mode == "rw" and (phase == "stock" or contents.splitlines()[:1] == ["1777"])
                return ("APPLIED" if ready else "UNCHANGED" if (mode, contents) == before else "PARTIAL",
                        f"mount {mode}, profile directory {contents}")

            self.sdb.mutate(lambda: self.sdb.script(prep + ":"), probe, phase + " preparation")
        paths = shlex.split(rpms)
        return self.license_cleanup.install(
            self.sdb, RPM_REPLACE + rpms, folder, phase, boot,
            installer=lambda command: self.install_transaction(command, paths, phase, boot),
        )

    def install_transaction(self, command, rpms, phase, boot):
        fmt = shlex.quote(r"%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SIGMD5}\n")
        expected = sorted(self.sdb.read(f"rpm -qp --qf {fmt} {shlex.join(rpms)}").splitlines())
        names = {line.split("|", 1)[0] for line in expected}
        need(len(names) == len(rpms) == len(expected), "incomplete staged RPM identities")

        def ids():
            return sorted(line for line in self.sdb.read(f"rpm -qa --qf {fmt}").splitlines()
                          if line.split("|", 1)[0] in names)

        def unchanged_state():
            return self.license_cleanup.verify(self.sdb), snapshot_hooks(self.sdb)[0]

        before = ids(), unchanged_state()

        def probe():
            self.license_cleanup.check_window(self.sdb, boot)
            after = ids()
            if after == expected and after != before[0]:
                for name in sorted(names):
                    try:
                        valid = self.sdb.read("rpm -V --noscripts " + shlex.quote(name))
                    except SdbCommandError as error:
                        return "PARTIAL", str(error)
                    if valid:
                        return "PARTIAL", f"{name}: {valid}"
                return "APPLIED", "candidate package identities and payloads verified"
            if (after, unchanged_state()) == before:
                self.license_cleanup.absent(self.sdb)
                return "UNCHANGED", "RPM state, hooks and absent licenses unchanged"
            return "PARTIAL", "installed RPM state differs from both the before state and the candidate"

        return self.sdb.mutate(lambda: self.sdb.script(command, timeout=180), probe, "rpm -U " + phase)

    def install_and_reboot(self, plan, before, folder):
        self.record_boot(folder, "before install", before["boot_id"])
        self.sdb.root(True)
        runtime = [self.base + "/entry-runtime.rpm"] if self.helper else []
        rpms = [self.base + "/training-" + name + ".rpm" for name in self.rpm_names] + runtime
        self.install_rpms(
            self.write_prefix()
            + f"mkdir -m 1777 -- {self.profiles}; test \"$(stat -c %a {self.profiles})\" = 1777; ",
            " ".join(rpms), folder, "instrumented", before["boot_id"],
        )
        self.finish_install(before, folder)

    def profile_environment(self, *, legacy_doubled=False):
        self.env = (f"ORDERFILE_ENTRY_PROCESS_PATH={self.profiles}/%p.entry",
                    f"LLVM_PROFILE_FILE={self.profiles}/%b-%p.profraw")
        env = " ".join(self.env)
        if legacy_doubled:
            env = env.replace("%", "%%")
        return f"[Manager]\nDefaultEnvironment={env}\n"

    def set_profile_labels(self, before, folder, boot):
        self.license_cleanup.check_window(self.sdb, boot)
        paths = {self.profiles: "*"}
        if self.helper:
            need(all(label[1].get("access") == "_" for label in before["elf"].values()),
                 "stock DALi SMACK access labels differ")
            owner = self.sdb.read(f"rpm -qf --qf '%{{NAME}}' {ENTRY_RUNTIME}")
            need(owner == "orderfile-entry-runtime", "unexpected entry runtime RPM owner")
            paths[ENTRY_RUNTIME] = "_"
        measured = {}
        for path, label in paths.items():
            q = shlex.quote(path)
            kind = "-d" if path == self.profiles else "-f"

            def readback():
                return smack_access(self.sdb.read(f"test {kind} {q} && test ! -L {q} && chsmack {q}"))

            if readback() != label:
                self.sdb.change(f"chsmack -a {shlex.quote(label)} {q}", readback, label, "label " + path)
            measured[path] = readback()
        need(measured == paths, "profile SMACK labels differ")
        write(folder/"profile-labels.json", {"boot_id": boot, "access": measured})

    def remove_old_entries(self, folder, boot):
        removed = []
        for name in OLD_ENTRY_NAMES:
            path = self.profiles + "/" + name
            q = shlex.quote(path)

            def readback():
                if not self.sdb.exists(path):
                    return None
                value = self.sdb.read(f"test -f {q} && test ! -L {q} && sha256sum -- {q}").split()
                need(len(value) == 2 and value[1] == path, "unexpected old entry identity")
                return value[0]

            checksum = readback()
            if checksum is not None:
                self.sdb.change("rm -- " + q, readback, None, "remove old entry " + name)
                need(readback() is None, "old entry remains")
                removed.append({"path": path, "sha256": checksum})
                write(folder/"obsolete-entry-files.json", {"boot_id": boot, "removed": removed})
        write(folder/"obsolete-entry-files.json", {"boot_id": boot, "removed": removed})

    @contextmanager
    def read_window(self, folder, operation, *, expected_boot=None):
        """Audit a root window. The caller may only read from the device."""
        initial = self.sdb.identity()
        boot = initial["boot_id"]
        row = {"operation": operation, "boot_id": boot, "started": datetime.now().isoformat(),
               "uid_before": initial["uid"], "uid_on": None, "uid_after": None, "status": "PREFLIGHT"}
        expected = expected_boot or self.training_boot
        opened = False
        try:
            if boot != expected:
                raise DeviceUnexpectedBoot(f"{operation}: expected boot {expected}, observed {boot}")
            if initial["uid"] != 5001:
                raise ProfileRootOffError(f"{operation}: expected SDK UID 5001, observed {initial['uid']}", row)
            opened = True
            self.sdb.root(True)
            active = self.sdb.identity()
            row["uid_on"] = active["uid"]
            if active["boot_id"] != boot:
                raise DeviceUnexpectedBoot(f"{operation}: boot changed after root on")
            need(active["uid"] == 0, "could not verify root window UID")
            yield row
            row["status"] = "PASS"
        except BaseException as error:
            row.update(status="READ_FAILED", reason=str(error))
            raise
        finally:
            try:
                if opened and self.sdb._identity_error is None:
                    off_error = None
                    try:
                        self.sdb.root(False)
                    except DeviceIdentityError:
                        raise
                    except (ValueError, OSError, subprocess.SubprocessError) as error:
                        off_error = error
                    try:
                        after = self.sdb.identity()
                    except DeviceIdentityError:
                        raise
                    except (ValueError, OSError, subprocess.SubprocessError) as error:
                        raise ProfileRootOffError(f"{operation}: root off UID could not be checked: {error}", row) from error
                    row["uid_after"] = after["uid"]
                    row["boot_after"] = after["boot_id"]
                    if after["uid"] != 5001:
                        raise ProfileRootOffError(f"{operation}: UID after root off is {after['uid']}", row) from off_error
                    if after["boot_id"] != boot:
                        raise DeviceUnexpectedBoot(f"{operation}: boot changed during the root window")
            except BaseException as error:
                row.update(status="ROOT_OFF_FAILED", reason=str(error))
                raise
            finally:
                row["finished"] = datetime.now().isoformat()
                with (folder/"root-windows.jsonl").open("a") as stream:
                    stream.write(json.dumps(row) + "\n")

    def check_smack_journal(self, folder, phase, *, expected_boot=None, reject=True):
        awk = ('{ n++; if (index($0, a) || index($0, b)) print } '
               'END { printf "OF_JOURNAL_LINES=%d\\n", n }')
        with checking("read current-boot SMACK journal"):
            expected = expected_boot or self.training_boot
            with self.read_window(folder, phase + " SMACK journal", expected_boot=expected):
                boot = self.sdb.identity()["boot_id"]
                if boot != expected:
                    raise DeviceUnexpectedBoot("device boot changed before journal audit")
                directory = shlex.quote(PurePosixPath(self.profiles).name)
                data = self.sdb.read(f"set -o pipefail; journalctl -b --no-pager -q -o cat | "
                                     f"awk -v a=liborderfile-entry.so -v b={directory} {shlex.quote(awk)}", timeout=120)
                if self.sdb.identity()["boot_id"] != boot:
                    raise DeviceUnexpectedBoot("device boot changed during journal audit")
            rows, _, count = data.rpartition("OF_JOURNAL_LINES=")
            need(count.isdecimal() and int(count) > 0, "current-boot journal is unavailable")
        denied, sdk = smack_denials(rows.splitlines(), self.profiles)
        write(folder/(phase + "-smack.json"), {"boot_id": boot, "journal_lines": int(count),
                                               "denial_count": len(denied), "denials": denied,
                                               "user_shell_denial_count": len(sdk), "user_shell_denials": sdk})
        if reject and denied:
            raise DeviceTargetError(f"{len(denied)} profile SMACK denials in the current boot")

    def profile_metadata(self, name):
        need(Path(name).name == name and name not in (".", ".."), "invalid profile filename")
        path = self.profiles + "/" + name
        q = shlex.quote(path)
        data = self.sdb.read(f"test -f {q} && test ! -L {q} && stat -c '%s|%u|%U|%Y' -- {q}")
        size, uid, owner, modified = data.split("|")
        digest = self.sdb.file_hash(path)
        need(re.fullmatch(r"[a-f0-9]{64}", digest), "invalid profile SHA256")
        label = re.search(r'\baccess="([^"]*)"', self.sdb.read("chsmack " + q))
        return {"name": name, "bytes": int(size), "uid": int(uid), "owner": owner, "mtime": int(modified),
                "access": label[1] if label else None, "sha256": digest}

    def inventory_pretraining(self, folder, route):
        with checking("inventory profiles before training"):
            with self.read_window(folder, "pretraining profile inventory") as window:
                listing = profile_names(self.sdb.read(profile_listing_command(self.profiles)), route)
                window["files"] = [self.profile_metadata(name) for name in listing["matching"]]
        write(folder/"pretraining-profiles.json", {"boot_id": self.training_boot, "route": route,
                                                  "metadata": window["files"], **listing})
        return listing["files"]

    def check_profile_filenames(self, folder, route, record, *, retained=None):
        with checking("list real training profile filenames"):
            with self.read_window(folder, "inventory before training continuation" if retained else "first profile inventory") as window:
                names = profile_names(self.sdb.read(profile_listing_command(self.profiles)), route)
                metadata = [self.profile_metadata(name) for name in names["matching"]]
                window["files"] = metadata
        pid = str(record["pid"])
        names["first_pid_matching"] = [name for name in names["matching"]
                                       if name == pid + ".entry" or name.endswith("-" + pid + ".profraw")]
        write(folder/"profile-filenames.json", {"boot_id": self.training_boot, "route": route,
                                               "first_app": record["app_id"], "first_pid": record["pid"],
                                               "metadata": metadata, **names})
        if names["percent_prefixed"] or not names["matching"]:
            raise DeviceTargetError(f"{route} profile filename gate failed: {len(names['matching'])} matching, "
                                    f"{len(names['percent_prefixed'])} percent-prefixed")
        if retained is not None:
            observed = {row["name"]: row["bytes"] for row in metadata}
            if any(observed.get(name) != size for name, size in retained.items()):
                raise DeviceTargetError(f"retained profile sizes differ: {observed}")

    def confirm_healthy_after_tool_failure(self, folder):
        need(getattr(self, "training_boot", None), "no verified instrumented boot")
        state = self.sdb.identity()
        if state["boot_id"] != self.training_boot:
            raise DeviceUnexpectedBoot("device rebooted during the failed checker")
        check_mount(state, self.expected_mount())
        status = self.sdb.read("systemctl --no-pager is-system-running || :; "
                               "systemctl --no-pager is-active display-manager.service || :")
        need(status.splitlines() in (["running", "active"], ["degraded", "active"]), "display readiness differs")
        units = self.sdb.failed_units()
        self.training_units(units, allow_legacy=True)
        apps = resident_apps(self.sdb, self.clean_stock["apps"])
        need(all(len(pids) == 1 for pids in apps.values()), "resident apps are not all running")
        self.check_smack_journal(folder, "tool-failure-health")
        if self.sdb.identity() != state:
            raise DeviceUnexpectedBoot("device identity changed during checker failure audit")
        return {"boot_id": state["boot_id"], "failed_units": units, "apps": apps, "recovery_directory": self.base}

    def profile_config_state(self):
        states = []
        for path in self.config:
            parent = str(PurePosixPath(path).parent)
            directory = self.sdb.read(f"if [ -d {shlex.quote(parent)} ]; then printf yes; fi") == "yes"
            checksum = None
            if self.sdb.exists(path):
                quoted = shlex.quote(path)
                fields = self.sdb.read(f"test -f {quoted} && test ! -L {quoted} && sha256sum -- {quoted}").split()
                need(len(fields) == 2 and fields[1] == path, "incomplete profile configuration identity")
                checksum = fields[0]
            states.append((directory, checksum))
        return states

    def restore_install_hooks(self, before, folder, phase, boot, *, backup_folder=None):
        self.license_cleanup.check_window(self.sdb, boot)
        staged = self.base + "/hooks.tar"
        checksum = sha(self.hook_backup_path(folder) if backup_folder is None else backup_folder/"hooks.tar")
        need(self.sdb.file_hash(staged) == checksum, "device hook backup differs")
        ready = restore_hooks(self.sdb, staged, before["hooks"])
        self.license_cleanup.check_window(self.sdb, boot)
        need(ready == before["hooks"], "hook restore differs from stock")
        write(folder/(phase + "-hooks.json"), {"status": "PASS", "boot_id": boot,
                                              "archive_sha256": checksum, "hooks": ready})

    def finish_install(self, before, folder, *, resumed_boot=None):
        boot_id = resumed_boot or before["boot_id"]
        if resumed_boot is not None:
            self.sdb.root(True)
            prep = self.write_prefix()
            if prep:
                self.sdb.change(prep + ":", lambda: mount_options(self.sdb.identity()["root_mount_line"]),
                                "rw" + self.expected_mount()[2:], "remount for retained G hooks")
        if self.license_cleanup is not None:
            self.set_profile_labels(before, folder, boot_id)
            self.restore_install_hooks(before, folder, "instrumented", boot_id)

        config = self.profile_environment()
        q = shlex.quote
        configs = " ".join(map(q, self.config))
        command = (f"for p in {configs}; do test ! -e \"$p\"; test ! -L \"$p\"; mkdir -p -- \"${{p%/*}}\"; "
                   + f"printf '%s' {q(config)} > \"$p\"; done")
        expected_config = [(True, sha256(config.encode()).hexdigest())] * len(self.config)
        if resumed_boot is not None:
            if self.license_cleanup is None:
                need(self.profile_config_state() == expected_config, "retained training environment differs")
            else:
                legacy = self.profile_environment(legacy_doubled=True)
                need(self.profile_config_state() == [(True, sha256(legacy.encode()).hexdigest())] * len(self.config),
                     "retained training environment differs from R9")
                replace = (f"for p in {configs}; do test -f \"$p\"; test ! -L \"$p\"; "
                           + f"printf '%s' {q(config)} > \"$p\"; done")
                self.sdb.change(replace, self.profile_config_state, expected_config,
                                "repair literal systemd profile markers", timeout=180)
                self.remove_old_entries(folder, boot_id)
        elif self.license_cleanup is None:
            self.sdb.script(command, timeout=180)
        else:
            self.sdb.change(command, self.profile_config_state, expected_config, "configure systemd environment",
                            timeout=180)
        self.sdb.shell("sync")
        self.record_boot(folder, "installed and environment configured", boot_id)
        deadline = time.monotonic() + self.sdb.reboot_timeout
        try:
            boot = self.reboot(folder, "instrumented", boot_id)
            self.training_boot = boot["boot_id"]
            self.training_failed_policy = boot.get("failed_unit_policy", "BASELINE")
            self.training_privilege_proof = boot.get("privilege_checker")
        except DeviceBootGateError as error:
            self.training_boot = error.state["boot_id"]
            write(folder/"instrumented-admission-failed.json", {"reason": str(error), "boot": error.state})
            raise
        except DeviceUnexpectedBoot:
            self.unexpected_boot = True
            raise
        try:
            self.sdb.root(False)
            self.record_boot(folder, "instrumented reboot", self.training_boot)
            if self.license_cleanup is not None:
                age = float(self.sdb.read("cat /proc/uptime").split()[0])
                need(0 <= age <= 300, "instrumented boot exceeded the resident startup window")
                deadline = min(deadline, time.monotonic() + max(0, 300 - age))
            self.check_instrumented_boot(folder, deadline=deadline)
            if self.license_cleanup is not None:
                self.check_smack_journal(folder, "instrumented-startup")
            self.record_boot(folder, "instrumented boot verified", self.training_boot)
        except DeviceUnexpectedBoot:
            self.unexpected_boot = True
            raise
        except DeviceIdentityError:
            raise
        except DeviceCheckError:
            raise
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            if self.license_cleanup is not None:
                write(folder/"instrumented-admission-failed.json", {"reason": str(error), "boot_id": self.training_boot})
                raise DeviceBootGateError(str(error), {"boot_id": self.training_boot}) from error
            self.sdb._stop_reboot(str(error))

    def before_workload_launch(self, app, folder):
        return None

    def check_workload_launch(self, app, folder, pid, launch_context, log):
        pass

    def verify_workload_exit(self, folder, app, pid, started):
        time.sleep(3)
        with self.read_window(folder, f"verify process {pid} exited"):
            need(not self.checked_read(f"if [ -e /proc/{pid}/stat ]; then cat /proc/{pid}/stat; fi"),
                 "terminated workload PID still running")

    def observe(self, app, folder, *, launch):
        q = shlex.quote
        frame = {}
        if launch:
            active = self.checked_read("app_launcher -S")
            need(not re.search(rf"(?m)^\s*{re.escape(app)} \(\d+\)\s*$", active),
                 "training app is already running: " + app)
            request = self.checked_read("date '+%m-%d %H:%M:%S.%3N%z'")

            def launch_status():
                candidates = re.findall(rf"(?m)^\s*{re.escape(app)} \((\d+)\)\s*$", self.sdb.read("app_launcher -S"))
                if len(candidates) == 1:
                    return "APPLIED", "successfully launched pid = " + candidates[0]
                return ("PARTIAL" if candidates else "UNCHANGED"), repr(candidates)

            launch_context = self.before_workload_launch(app, folder)
            status = self.sdb.mutate(lambda: self.sdb.shell("app_launcher -s " + q(app)), launch_status,
                                     "launch " + app)
            matched = re.search(r"successfully launched pid = (\d+)", status)
            if not matched:
                raise DeviceCheckError(f"could not parse app_launcher PID for {app}: {status}")
            pid = int(matched[1])
            time.sleep(4)  # Single settle interval after the stock app-launch path.
            log = self.checked_read(f"dlogutil -d --pid {pid} --color never -v threadtime")
            path = folder / f"{pid}.dlog"
            path.write_text(log)
            self.check_workload_launch(app, folder, pid, launch_context, log)
            current = [line for line in log.splitlines() if line[:18] >= request[:18]]
            swap = next((line for line in current if "/DALI " in line and "eglSwapBuffers finished." in line), None)
            need(swap and all(any(marker in line for line in current) for marker in
                              ("[WL_BUFFER_CREATE]", app + ":Application:")),
                 "device app did not show first render/commit evidence")
            frame = {"first_swap": swap, "frame_log": descriptor(path)}
        else:
            status = self.checked_read("app_launcher -S")
            matched = re.search(rf"(?m)^\s*{re.escape(app)} \((\d+)\)\s*$", status)
            if not matched:
                raise DeviceTargetError("resident app is not running: " + app)
            pid = int(matched[1])

        with self.read_window(folder, f"read process {pid}"):
            stat = self.checked_read(f"cat /proc/{pid}/stat")
            fields = stat.rpartition(")")[2].split()
            if len(fields) < 20 or not fields[19].isdigit():
                raise DeviceCheckError(f"could not parse /proc/{pid}/stat")
            ticks = int(fields[19])
            environment = self.checked_read(f"set -o pipefail; tr '\\000' '\\n' < /proc/{pid}/environ | "
                                            "awk '/^ORDERFILE_ENTRY_PROCESS_PATH=|^LLVM_PROFILE_FILE=/'")
            need(set(environment.splitlines()) == set(self.env), "device process did not inherit both profile paths")
            maps = folder / f"{pid}.maps"
            maps.write_text(self.checked_read(f"cat /proc/{pid}/maps") + "\n")

        def exit_status():
            current = self.sdb.read(f"if [ -r /proc/{pid}/stat ]; then cat /proc/{pid}/stat; fi")
            return ("UNCHANGED", "original PID remains") if current else ("APPLIED", "original PID exited")

        self.sdb.mutate(lambda: self.sdb.shell("app_launcher -t " + q(app)), exit_status, "terminate " + app)
        self.verify_workload_exit(folder, app, pid, time.monotonic())
        selected = {line.split(None, 5)[5] for line in maps.read_text().splitlines()
                    if len(line.split(None, 5)) == 6 and line.split()[1].startswith("r-x")}
        return {
            "pid": pid, "start_ticks": ticks, "boot_id": self.training_boot, "normal_exit": True,
            "app_id": app, "maps": descriptor(maps),
            **frame,
            "providers": sorted(n for n, item in self.targets.items() if item["link"] and item["path"] in selected),
        }

    def checked_read(self, command):
        with checking(command):
            return self.sdb.read(command)

    def train_and_pull(self, plan, folder, *, retained=None):
        self.sdb.retry_read(self.sdb.verify_serial, "read board serial before training")
        raw = folder / "raw"
        raw.mkdir()
        scenes = {"TRAIN": [], "HELD_OUT": []}
        seen = set()
        pretraining = []
        if retained is not None:
            first = retained["first"]
            need(first["app_id"] == plan["apps"][0] and first["boot_id"] == self.training_boot
                 and first["normal_exit"] is True, "retained first application evidence differs")
            for key in ("maps", "frame_log"):
                artifact(folder, first[key])
            self.check_profile_filenames(folder, plan["route"], first, retained=retained["sizes"])
            scenes["TRAIN"].append(first)
            seen.add(first["pid"])
            pretraining = retained["pretraining"]
        elif self.license_cleanup is not None:
            pretraining = self.inventory_pretraining(folder, plan["route"])
        for scene, apps in (("TRAIN", plan["apps"] * 2), ("HELD_OUT", plan["apps"][::-1])):
            if retained is not None and scene == "TRAIN":
                apps = apps[1:]
            for app in apps:
                self.record_boot(folder, f"{scene} before {app}", self.training_boot)
                record = self.observe(app, folder, launch=True)
                self.record_boot(folder, f"{scene} after {app}", self.training_boot)
                need(record["pid"] not in seen, "device training PID reused")
                if not seen and self.license_cleanup is not None:
                    write(folder/"first-application.json", record)
                seen.add(record["pid"])
                scenes[scene].append(record)
        for app in ("ise-default-dali", "org.tizen.systemui"):
            self.record_boot(folder, f"TRAIN before {app}", self.training_boot)
            record = self.observe(app, folder, launch=False)
            self.record_boot(folder, f"TRAIN after {app}", self.training_boot)
            need(record["pid"] not in seen, "resident process PID reused")
            seen.add(record["pid"])
            scenes["TRAIN"].append(record)
        self.record_boot(folder, "before capture pull", self.training_boot)
        files = self.pull_profiles(folder, raw, plan["route"], scenes, pretraining)
        self.record_boot(folder, "after capture pull", self.training_boot)
        if self.license_cleanup is not None:
            self.check_smack_journal(folder, "instrumented-trained")
        return {"route": plan["route"], "boot_id": self.training_boot, "scenes": scenes, "profile_files": files,
                "failed_unit_policy": self.training_failed_policy,
                "privilege_checker": getattr(self, "training_privilege_proof", None),
                "launch_app_ids": plan["apps"],
                "workload_app_ids": [*plan["apps"], "ise-default-dali", "org.tizen.systemui"],
                "providers": {n: item["link"] for n, item in self.targets.items() if item["link"]}}

    def profile_exclusion(self, name, pid, metadata):
        return None

    def pull_profiles(self, folder, raw, route, scenes, pretraining):
        files, excluded = {}, {}
        with checking("read and pull raw profiles"):
            with self.read_window(folder, "raw profile inventory, SHA256 and pull") as window:
                listing = profile_names(self.sdb.read(profile_listing_command(self.profiles)), route)
                pretraining_percent = [name for name in pretraining if name.startswith("%")]
                if listing["percent_prefixed"] or pretraining_percent or not listing["matching"]:
                    raise DeviceTargetError(f"{route} final profile filename gate failed: {listing}; "
                                            f"pretraining percent-prefixed files: {pretraining_percent}")
                first = scenes["TRAIN"][0]
                pid = str(first["pid"])
                write(folder/"profile-filenames.json", {
                    "boot_id": self.training_boot, "route": route, "first_app": first.get("app_id"),
                    "first_pid": first["pid"], "first_pid_matching": [
                        name for name in listing["matching"]
                        if name == pid + ".entry" or name.endswith("-" + pid + ".profraw")],
                    "pretraining": sorted(pretraining), **listing,
                })
                available = set(listing["matching"])
                window["files"] = files
                window["excluded"] = excluded

                def pull(name, origin, pid):
                    meta = self.profile_metadata(name)
                    reason = self.profile_exclusion(name, pid, meta)
                    if reason:
                        excluded[name] = {**meta, "origin": origin, "pid": pid, "reason": reason}
                        return None
                    local = self.sdb.pull(self.profiles + "/" + name, raw)
                    need(local.stat().st_size == meta["bytes"] and sha(local) == meta["sha256"],
                         "profile changed during transfer: " + name)
                    ref = descriptor(local)
                    files[name] = {**meta, "origin": origin, "pid": pid, "artifact": ref}
                    return ref

                for name in pretraining:
                    if name in available:
                        pull(name, "pretraining", int(Path(name).stem.rsplit("-", 1)[-1]))
                for scene, rows in scenes.items():
                    for record in rows:
                        pid = record["pid"]
                        if route == "entry":
                            name = f"{pid}.entry"
                            if name in available and name not in pretraining:
                                ref = pull(name, scene, pid)
                                if ref:
                                    record["entry"] = ref
                        else:
                            record["temporal"] = {}
                            for provider in record["providers"]:
                                bid = self.targets[provider]["link"]["deployment"]["packaged_build_id"]
                                need(re.fullmatch(r"[0-9a-f]+", bid), "invalid training Build ID")
                                name = f"{bid}-{pid}.profraw"
                                if name in available and name not in pretraining:
                                    ref = pull(name, scene, pid)
                                    if ref:
                                        record["temporal"][bid] = ref
        write(folder/"raw-profiles.json", {"boot_id": self.training_boot, "files": files,
                                          "excluded": excluded,
                                          "unattributed": sorted(available - files.keys() - excluded.keys())})
        return files

    def restore_and_verify(self, plan, before, folder):
        old_boot = self.record_boot(folder, "before stock restore", getattr(self, "training_boot", before["boot_id"]),
                                    restore=True)
        staged = self.base + "/hooks.tar"
        backup = self.hook_backup_path(folder)
        need(backup.is_file(), "local recovery archive missing")
        self.sdb.root(True)
        need(self.sdb.file_hash(staged) == sha(backup), "device recovery archive differs")
        rpms = " ".join(self.base + "/stock-" + name + ".rpm" for name in self.rpm_names)
        self.install_rpms(self.write_prefix(), rpms, folder, "stock", old_boot)
        if self.helper:
            def helper_state():
                installed = self.sdb.read("if rpm -q orderfile-entry-runtime; then :; fi")
                return (installed.startswith("orderfile-entry-runtime-"),
                        self.sdb.file_hash("/usr/lib/liborderfile-entry.so")
                        if self.sdb.exists("/usr/lib/liborderfile-entry.so") else None)

            command = "if rpm -q orderfile-entry-runtime >/dev/null; then rpm -e orderfile-entry-runtime; fi"
            if self.license_cleanup is None:
                self.sdb.shell(command)
            else:
                self.sdb.change(command, helper_state, (False, None), "erase entry runtime RPM")
                need(helper_state() == (False, None), "entry runtime still present after stock restoration")
        if self.license_cleanup is not None:
            self.restore_install_hooks(before, folder, "stock", old_boot)
        for path, existed in zip(self.config, before["config_dirs"]):
            directory = str(PurePosixPath(path).parent)
            if self.license_cleanup is None:
                self.sdb.shell("rm -f -- " + shlex.quote(path))
                if not existed:
                    q = shlex.quote(directory)
                    self.sdb.shell(f"if [ -d {q} ]; then rmdir -- {q}; fi")
            else:
                self.sdb.remove(path)
                if not existed:
                    self.sdb.remove(directory, directory=True)
        if self.license_cleanup is None:
            restore_hooks(self.sdb, staged, before["hooks"])
        self.sdb.shell("sync")
        old_boot = self.record_boot(folder, "stock restored before reboot", old_boot, restore=True)
        restored = self.reboot(folder, "stock", old_boot)
        restored_boot = restored["boot_id"]
        self.sdb.root(False)
        self.record_boot(folder, "stock reboot", restored_boot)
        after = self.stock_state()
        if self.privilege_proof is not None:
            need(after["failed_units"] == restored["failed_units"], "failed units changed after stock proof")
            after.update(privilege_checker=restored["privilege_checker"],
                         failed_unit_policy=restored["failed_unit_policy"])
        write(folder/"stock-observed-after.json", after)
        from collect import check_device_restoration
        check_device_restoration(before, after)
        self.record_boot(folder, "stock verified", restored_boot)
        with self.sdb.elevated():
            if self.license_cleanup is None:
                self.sdb.shell("rm -rf -- " + self.profiles + " " + self.base)
            else:
                self.sdb.remove(self.profiles, recursive=True)
                self.sdb.remove(self.base, recursive=True)
                need(not self.sdb.exists(self.profiles) and not self.sdb.exists(self.base),
                     "profile or recovery directory remains after stock verification")
        if self.license_cleanup is not None:
            try:
                self.check_smack_journal(folder, "stock-restored", expected_boot=restored_boot, reject=False)
            except ProfileRootOffError:
                raise
            except DeviceCheckError as error:
                write(folder/"stock-restored-smack.json", {"boot_id": restored_boot, "reason": str(error),
                                                            "denial_count": None,
                                                            "user_shell_denial_count": None})
        return after


def verify_package_files(stock, training, installed, package):
    need(stock and len({line.split("\t", 1)[0] for line in stock}) == len(stock)
         and sorted(stock) == sorted(training) == sorted(installed),
         "installed, stock and training RPM file inventories differ: " + package)


def check_rpm_package_scope(actual, expected, arm):
    need(isinstance(expected, dict) and expected, f"{arm}: approved RPM package scope is missing")
    need(isinstance(actual, dict), f"{arm}: RPM package inventory is missing")
    missing = sorted(expected.keys() - actual.keys())
    extra = sorted(actual.keys() - expected.keys())
    need(not missing and not extra, f"{arm}: RPM replacement package scope differs "
         f"(missing: {', '.join(missing) or 'none'}; extra: {', '.join(extra) or 'none'})")


def rpm_file_inventories(board, stock, replacement, *, arm="device deployment"):
    check_rpm_package_scope(replacement, stock, arm)
    query = rpm_args("-qp", "--qf", RPM_FILE_FORMAT)
    inventories = {}
    for name in sorted(stock):
        inventories[name] = {role: subprocess.check_output([*query, files[name]], text=True).splitlines()
                             for role, files in (("stock", stock), ("replacement", replacement))}
        inventories[name]["installed"] = board.read(
            f"rpm -q --qf {shlex.quote(RPM_FILE_FORMAT)} {shlex.quote(name)}").splitlines()
    return inventories


def check_rpm_replacement(inventories, expected, arm):
    check_rpm_package_scope(inventories, expected, arm)
    for name, row in inventories.items():
        verify_package_files(row["stock"], row["replacement"], row["installed"], name)
