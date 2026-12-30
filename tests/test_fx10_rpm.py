"""Exercise on-device RPM dispatch and strict package scope without a device."""

from copy import deepcopy
from pathlib import Path
import shlex
import subprocess
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from device_sdb import Collection, Sdb, SdbCommandError
from measurement_gate import verify_in_boot
from physical import run_in_boot
from provenance import descriptor, read, write
from test_device_v12 import TEST_ENDPOINT, locks_for, mock_in_boot, service_restart_fixture
from test_fx8 import strict_fixture
from verify_device_receipts import verify

RUN_HOST = subprocess.run


class OnlineRpmDispatch(unittest.TestCase):
    def transport(self, folder, uid, writable, tmpdir="/var/tmp"):
        board = Sdb(TEST_ENDPOINT, "fixture-board", "fixture-image", rpm_tmpdir=tmpdir)
        called = folder/"rpm-invocations"
        rpm = folder/"rpm"
        rpm.write_text(f"""#!/bin/sh
printf '%s\n' "$*" >> {shlex.quote(str(called))}
case "$1" in
  -q) printf 'fixture-0:1-1.armv7l\n' ;;
  -qp) printf 'fixture\n' ;;
  -V|--define) : ;;
  *) exit 64 ;;
esac
""")
        rpm.chmod(0o755)

        def execute(argv, **options):
            self.assertEqual(argv[:4], ["sdb", "-s", TEST_ENDPOINT, "shell"])
            self.assertTrue(options["close_fds"])
            preface = f"""
PATH={shlex.quote(str(folder))}:/usr/bin:/bin
id() {{ printf '%s\n' {uid}; }}
test() {{
    case "$1" in
        -d) return 0 ;;
        -w) return {0 if writable else 1} ;;
    esac
    command test "$@"
}}
"""
            return RUN_HOST(["/bin/sh", "-c", preface + argv[-1]], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, check=False)

        return board, called, execute

    def test_stock_query_and_verification_run_with_unwritable_directory(self):
        example = Path(__file__).resolve().parents[1]/"examples/v12/tizen_site_adapter.py"
        verify_packages = run_path(str(example))["verify_packages"]
        with TemporaryDirectory() as temp:
            board, called, execute = self.transport(Path(temp), uid=5001, writable=False)
            with patch("device_sdb.subprocess.run", side_effect=execute):
                state = verify_packages(board, {"fixture": "fixture-0:1-1.armv7l"})
                self.assertEqual(board.read("rpm -qp fixture.rpm"), "fixture")
            self.assertEqual(state, {"fixture": {"rc": 0, "output": []}})
            self.assertEqual([line.split()[0] for line in called.read_text().splitlines()], ["-q", "-V", "-qp"])

    def test_install_reports_unwritable_directory(self):
        with TemporaryDirectory() as temp:
            folder = Path(temp)
            board, called, execute = self.transport(folder, uid=0, writable=False)
            collection = Collection(board, {}, None)
            with (patch("device_sdb.subprocess.run", side_effect=execute),
                  self.assertRaisesRegex(SdbCommandError, r"rpm_tmpdir=/var/tmp uid=0 failed check: test -w")):
                collection.install_rpms("", "fixture.rpm", folder, "candidate", "fixture-boot")
            self.assertFalse(called.exists())

    def test_install_refuses_outside_root_window(self):
        for tmpdir in ("/var/tmp", None):
            with self.subTest(tmpdir=tmpdir), TemporaryDirectory() as temp:
                folder = Path(temp)
                board, called, execute = self.transport(folder, uid=5001, writable=True, tmpdir=tmpdir)
                collection = Collection(board, {}, None)
                with (patch("device_sdb.subprocess.run", side_effect=execute),
                      self.assertRaisesRegex(SdbCommandError, r"uid=5001 failed check: root window")):
                    collection.install_rpms("", "fixture.rpm", folder, "candidate", "fixture-boot")
                self.assertFalse(called.exists())

    def test_mixed_script_uses_temporary_directory_only_for_root_install(self):
        with TemporaryDirectory() as temp:
            folder = Path(temp)
            board, called, execute = self.transport(folder, uid=0, writable=True)
            with patch("device_sdb.subprocess.run", side_effect=execute):
                board.script("rpm -qp fixture.rpm; rpm --install fixture.rpm; rpm -vhU fixture.rpm")
            self.assertEqual(called.read_text().splitlines(), [
                "-qp fixture.rpm", "--define _tmppath /var/tmp --install fixture.rpm",
                "--define _tmppath /var/tmp -vhU fixture.rpm",
            ])


class OfflineRpmScope(unittest.TestCase):
    def test_in_boot_rejects_consistent_inventory_from_an_unrelated_package(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            lane = root/"measurement"
            with patch("physical.restart_service", side_effect=service_restart_fixture):
                run_in_boot(mock_in_boot(root), lane, locks_for(root), ("A", "G"), trials=1)
            original = read(lane/"in-boot-evidence.json")
            for arm in ("A", "G", "stock"):
                with self.subTest(arm=arm):
                    index = deepcopy(original)
                    if arm == "stock":
                        item, key = index, "stock_rpm_replacement"
                    else:
                        item = next(row for row in index["arms"] if row["arm"] == arm)
                        key = "rpm_replacement"
                    inventory = read(Path(item[key]["path"]))
                    folder = root/arm
                    folder.mkdir()
                    irrelevant = folder/"inventory.json"
                    rows = inventory["fixture"]
                    self.assertEqual(rows["stock"], rows["replacement"])
                    self.assertEqual(rows["stock"], rows["installed"])
                    write(irrelevant, {"unrelated": rows})
                    item[key] = descriptor(irrelevant)
                    write(folder/"in-boot-evidence.json", index)
                    with self.assertRaisesRegex(ValueError, rf"{arm}: .*missing: fixture; extra: unrelated"):
                        verify_in_boot(folder)

    def test_dali_rejects_resealed_inventory_from_an_unrelated_package(self):
        def substitute(inventory):
            old, = inventory
            inventory["unrelated"] = inventory.pop(old)

        for gate, label in (("entry-inventory", "Entry"), ("candidate-inventory", "G")):
            with self.subTest(gate=gate), TemporaryDirectory() as temp:
                with self.assertRaisesRegex(ValueError, rf"{label}: .*missing: example; extra: unrelated"):
                    verify(*strict_fixture(Path(temp), {gate: substitute}))
