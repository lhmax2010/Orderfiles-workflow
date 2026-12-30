"""Reference stock verifier and headed ARM collection adapter for Tizen SDB."""

import re
import shlex

from device_hooks import snapshot_hooks
from device_licenses import LicenseCleanup
from device_sdb import Sdb, resident_apps
from physical import HeadedCollection
from privilege_boot import PrivilegeBootProof
from provenance import need

NEVRA = r"%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n"


def verify_packages(board, packages):
    pretty = shlex.quote(NEVRA)
    names = shlex.join(sorted(packages))
    actual = board.read(f"rpm -q --qf {pretty} -- {names}").splitlines()
    need(sorted(actual) == sorted(packages.values()), "installed package NEVRA differs from stock")
    result = {}
    for name in sorted(packages):
        output = board.read(f'r=0; rpm -V --noscripts -- {shlex.quote(name)} 2>&1 || r=$?; '
                            'printf "\\nOF_RPM_STATUS=%s\\n" "$r"')
        body, sep, rc = output.rpartition("\nOF_RPM_STATUS=")
        need(sep and rc.isdecimal(), "missing package verification result")
        result[name] = {"rc": int(rc), "output": body.splitlines() if body else []}
    return result


def stock_reader(board, expected):
    identity = board.identity()
    apps = resident_apps(board, expected["apps"])
    need(all(len(pids) == 1 for pids in apps.values()), "resident applications differ")
    hashes = {}
    for path in expected["elf"]:
        q = shlex.quote(path)
        label = board.read(f'test -f {q}; test ! -L {q}; chsmack {q}')
        fields = dict(re.findall(r'\b(access|exec|mmap|transmute)="([^"]*)"', label))
        hashes[path] = [board.file_hash(path), fields]
    rpm = verify_packages(board, expected["packages"])
    hooks, _ = snapshot_hooks(board)
    kernel, units = board.read("uname -r"), board.failed_units()
    need(board.identity() == identity, "device identity changed during stock verification")
    return {**identity, "kernel": kernel, "apps": apps, "packages": expected["packages"],
            "elf": hashes, "rpm_verify": rpm, "hooks": hooks, "failed_units": units,
            "nevra_missing": [],
            "elf_differences": sorted(path for path, value in hashes.items() if value != expected["elf"][path])}


def adapter(settings):
    """Create an admitted training transport using the private site configuration."""
    board = Sdb(settings["endpoint"], settings["serial"], settings["image"],
                rpm_tmpdir=settings["rpm_tmpdir"])
    baseline = settings["stock"]
    proof = settings["privilege_checker"]
    checker = PrivilegeBootProof(proof["commands"], proof["database_sha256"],
                                 commands_sha256=proof["commands_sha256"])
    rules = settings["license_paths"]
    verification = LicenseCleanup(rules["inventory"], {name: set(items) for name, items in rules["allowed"].items()},
                                  lambda dev: verify_packages(dev, baseline["packages"]), baseline["rpm_verify"])
    return HeadedCollection(board, baseline, lambda dev: stock_reader(dev, baseline), required_mode=settings["display_mode"],
                            privilege_proof=checker, license_cleanup=verification)
