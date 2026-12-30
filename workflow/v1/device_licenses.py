"""Preserve the admitted absence of specific RPM-owned license paths."""

import re
import shlex
import subprocess

from provenance import need, write

ROOT = "/usr/share/licenses"
q = shlex.quote


class LicenseGateError(ValueError):
    pass


class LicenseCleanup:
    def __init__(self, inventory, allowed, verify, verification):
        self.trees = []
        self.verify = verify
        self.verification = verification
        seen = set()
        for name, entries in sorted(inventory.items()):
            need(re.fullmatch(r"[A-Za-z0-9_+.][A-Za-z0-9_.+-]*", name) and name not in (".", ".."),
                 "invalid license package")
            directory = ROOT + "/" + name
            need(directory in entries and entries[directory] is None, "missing license directory inventory")
            files = {path: digest for path, digest in sorted(entries.items()) if path != directory}
            need(files and all(re.fullmatch(re.escape(directory) + r"/LICENSE[.A-Za-z0-9_-]*", path)
                               and re.fullmatch(r"[a-f0-9]{64}", digest or "")
                               for path, digest in files.items()), "invalid scoped license files")
            need(set(entries) <= allowed.get(name, set()) and not seen.intersection(entries),
                 "license path outside baseline missing list")
            seen.update(entries)
            self.trees.append((directory, files))

    def absent(self, sdb):
        for directory, files in self.trees:
            sdb.read("; ".join([f'test "$(readlink -f -- {ROOT})" = {ROOT}', *[
                f"test ! -e {q(path)}; test ! -L {q(path)}" for path in (directory, *files)
            ]]))

    @staticmethod
    def hash_command(path):
        path = q(path)
        return f"test -f {path} && test ! -L {path} && sha256sum -- {path}"

    def validate_created(self, sdb):
        for directory, files in self.trees:
            path = q(directory)
            actual = sdb.read(f'test "$(readlink -f -- {path})" = {path}; '
                               f"test -d {path}; test ! -L {path}; find {path} -mindepth 1 -maxdepth 1 -print")
            need(sorted(actual.splitlines()) == list(files), "unexpected license directory entries: " + directory)
            # Keep the wrapped SDB service request short even for packages with several licenses.
            for item, digest in files.items():
                try:
                    actual = sdb.read(self.hash_command(item)).split()
                except (ValueError, OSError, subprocess.SubprocessError) as error:
                    raise ValueError(f"cannot verify license {item}: {error}") from error
                need(actual == [digest, item], f"license SHA256 differs: {item} ({actual[:1]})")

    def install(self, sdb, command, folder, phase, boot, installer=None):
        path = folder / (phase + "-licenses.json")
        evidence = {"phase": phase, "boot_id": boot, "status": "PREFLIGHT", "removed": []}
        self.record(path, evidence, "pre-install absence", lambda: self.check_absent(sdb, boot))
        evidence.update(status="ABSENT", preinstall_absent=self.paths())
        write(path, evidence)
        output = installer(command) if installer else sdb.script(command, timeout=180)
        evidence.update(status="INSTALLED", rpm_output=output)
        write(path, evidence)
        self.finish(sdb, folder, phase, boot, evidence)
        return output

    def paths(self):
        return sorted(p for directory, files in self.trees for p in (directory, *files))

    @staticmethod
    def check_window(sdb, boot):
        from device_sdb import DeviceUnexpectedBoot

        identity = sdb.identity()
        if identity["boot_id"] != boot:
            raise DeviceUnexpectedBoot(f"license cleanup: expected boot {boot}, observed {identity['boot_id']}")
        need(identity["uid"] == 0 and identity["root_mount"] == "rw", "license cleanup requires rw installation window")

    def check_absent(self, sdb, boot):
        self.check_window(sdb, boot)
        self.absent(sdb)

    @staticmethod
    def record(path, evidence, stage, action):
        from device_sdb import DeviceIdentityError, DeviceUnexpectedBoot

        try:
            return action()
        except (DeviceIdentityError, DeviceUnexpectedBoot):
            raise
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            output = getattr(error, "stdout", None)
            diagnostic = output.decode(errors="replace").strip() if isinstance(output, bytes) else output
            reason = diagnostic or str(error)
            evidence.update(status="BLOCKED", step=stage, reason=reason)
            write(path, evidence)
            raise LicenseGateError(f"{evidence['phase']} license cleanup, {stage}: {reason}") from error

    def finish(self, sdb, folder, phase, boot, prior):
        """Finish a transaction with the pre-install absence from that same boot."""
        path = folder / (phase + "-licenses.json")
        need(prior["phase"] == phase and prior["boot_id"] == boot and not prior["removed"]
             and prior.get("preinstall_absent") == self.paths(), "missing same-window license absence evidence")
        evidence = {key: value for key, value in prior.items() if key not in ("step", "reason")}
        evidence.update(status="INSTALLED", removed=[])
        write(path, evidence)

        def guard(action, stage):
            return self.record(path, evidence, stage, action)

        def after():
            self.check_window(sdb, boot)
            self.validate_created(sdb)
            self.check_window(sdb, boot)

        guard(after, "post-install payload and directory inventory")

        def remove(target, command, matches):
            def probe():
                self.check_window(sdb, boot)
                if not sdb.exists(target):
                    return "APPLIED", "path absent"
                if matches():
                    return "UNCHANGED", "path still matches the install receipt"
                return "PARTIAL", "path no longer matches the install receipt"

            sdb.mutate(lambda: sdb.shell(command), probe, "delete license " + target)

        for directory, files in self.trees:
            for target, digest in files.items():
                command = (f"actual=$({self.hash_command(target)}); "
                           f'test "${{actual%% *}}" = {digest}; rm -- {q(target)}')
                guard(lambda: remove(target, command, lambda: sdb.read(self.hash_command(target)).split()
                                     == [digest, target]), target)
                evidence["removed"].append({"path": target, "type": "file", "sha256": digest})
                write(path, evidence)
            quoted = q(directory)
            empty = f"test -d {quoted} && test ! -L {quoted} && find {quoted} -mindepth 1 -maxdepth 1 -print"
            guard(lambda: remove(directory, "rmdir -- " + quoted, lambda: sdb.read(empty) == ""), directory)
            evidence["removed"].append({"path": directory, "type": "directory", "sha256": None})
            write(path, evidence)
        guard(lambda: self.absent(sdb), "post-cleanup absence")
        evidence["rpm_verify"] = guard(lambda: self.verify(sdb), "RPM verification")
        guard(lambda: need(evidence["rpm_verify"] == self.verification, "rpm -V differs from stock"), "RPM verification")
        evidence["status"] = "PASS"
        write(path, evidence)
