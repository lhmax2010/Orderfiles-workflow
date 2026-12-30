"""Exercise the independent retained-site approval at the public CLI."""

from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from provenance import descriptor, read, sha, write


PUBLIC = Path(__file__).resolve().parents[1]


class RetainedSiteApproval(unittest.TestCase):
    def test_rehashed_plan_cannot_replace_the_approved_site(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            profile = PUBLIC/"examples/v12/gstreamer.json"
            site = root/"site.json"
            bootstrap = root/"bootstrap.json"
            approvals = root/"approvals.json"
            plan = root/"plan.json"
            settings = {"guest_compilers": {"clang": {"sha256": "a"*64}},
                        "product_build_id_stock": {"fixture.so": {"sha256": "b"*64}}}
            write(site, settings)
            write(bootstrap, {"site": {"toolchain": {"compilers": {"clang": "a"*64}}}})
            group = {"profile": descriptor(profile), "bootstrap": descriptor(bootstrap)}
            approved = {"schema": "orderfile-retained-site-approvals-v1", "packages": {
                read(profile)["package"]: {"bootstrap_sha256": sha(bootstrap), "site_sha256": sha(site)}}}
            write(approvals, approved)
            approval_pin = sha(approvals)
            for case, reason in (
                    ("changed file", "retained site SHA256 differs"),
                    ("rehashed plan", "retained site SHA256 differs"),
                    ("rehashed approval", "site approval record SHA256 differs")):
                with self.subTest(case=case):
                    write(site, settings)
                    group["site"] = descriptor(site)
                    changed = {**settings, "product_build_id_stock": {"fixture.so": {"sha256": "c"*64}}}
                    write(site, changed)
                    if case != "changed file":
                        group["site"] = descriptor(site)
                    if case == "rehashed approval":
                        approved["packages"][read(profile)["package"]]["site_sha256"] = sha(site)
                        write(approvals, approved)
                    write(plan, {"route": "entry", "groups": [group]})
                    out = root/case
                    result = subprocess.run([sys.executable, "-B", PUBLIC/"orderfile-workflow", "v12", "verify-build-id",
                                             "--plan", plan, "--output", out, "--site-approvals", approvals,
                                             "--site-approvals-sha256", approval_pin], capture_output=True, text=True)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(reason, result.stderr)
                    self.assertFalse((out/"retained-build-id.json").exists())
