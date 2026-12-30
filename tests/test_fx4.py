"""Fresh-site release and receipt verification regressions."""
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from release_v12 import check, scan, seal, sha
from rpm_temp import rpm_args, scratch


class FreshSite(unittest.TestCase):
    def test_out_of_band_checksum(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "file.txt").write_text("fixture\n")
            count = seal(root, set())
            self.assertEqual(check(root, set(), sha(root / "SHA256SUMS")), count)
            with self.assertRaisesRegex(ValueError, "out-of-band"):
                check(root, set(), "0" * 64)

    def test_documentation_address_scope(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture"
            from ipaddress import IPv4Address, IPv6Address
            # The scanner test needs real address syntax in the generated fixture.
            path.write_text(f"{IPv4Address(0xc0000201)} and {IPv6Address((0x20010db8 << 96) + 1)}")
            documented = {}
            self.assertEqual(scan({"tests/fixture": path}, set(), documentation=documented), [])
            self.assertEqual(len(documented["tests/fixture"]), 2)
            findings = scan({"workflow/fixture": path}, set())
            self.assertEqual(findings, [{"file": "workflow/fixture", "scope": "payload",
                                         "rule": "unapproved_address", "matches": 2}])

    def test_rpm_uses_site_scratch_when_default_is_read_only(self):
        with TemporaryDirectory() as tmp, patch.dict(os.environ, {
                "TMPDIR": "/sys", "ORDERFILE_RPM_TMPDIR": tmp}):
            command = rpm_args("--eval", "%{_tmppath}", tool="rpmbuild")
            self.assertEqual(subprocess.check_output(command, text=True).strip(), tmp)
            bad = Path(tmp) / "file"
            bad.touch()
            with patch.dict(os.environ, {"ORDERFILE_RPM_TMPDIR": str(bad)}):
                with self.assertRaisesRegex(ValueError, r"file is not writable: File exists"):
                    scratch()
