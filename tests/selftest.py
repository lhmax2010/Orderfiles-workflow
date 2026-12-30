"""Offline installation self-test. No product checkout, package database or device required."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sys
import subprocess
from tempfile import TemporaryDirectory
import unittest

from admission import ROLES, tool
from cli import ROOT, vendor
from profile import document, load
from rpm_temp import scratch
from provenance import need, sha


def main():
    p=argparse.ArgumentParser(prog="orderfile-workflow selftest")
    p.add_argument("--site",type=Path,default=os.environ.get("ORDERFILE_SITE"))
    args=p.parse_args(sys.argv[2:])
    try:
        need(sys.version_info[:2] in ((3,10),(3,11)), "selftest requires Python 3.10 or 3.11")
        need(args.site,"provide --site or ORDERFILE_SITE with the approved tool inventory")
        site=document(Path(args.site))
        if "rpm_tmpdir" in site:
            os.environ["ORDERFILE_RPM_TMPDIR"] = site["rpm_tmpdir"]
        directory = scratch()
        os.environ["ORDERFILE_RPM_TMPDIR"] = str(directory)
        roles = site["tools"].keys()
        need("lld" in roles and roles <= ROLES.keys(), "host tool inventory must declare LLD and recognized tool roles")
        for role in roles:
            tool(site,role)
        os.environ["K1_HOST_LLD"] = os.environ["ORDERFILE_LLD"]
        need(shutil.which("cc"),"host cc required for real linker fixtures")
        for row in (site["guest_lld"],*site["guest_compilers"].values()):
            need(re.fullmatch("[0-9a-f]{64}",row["sha256"]) and Path(row["path"]).is_absolute()
                 and re.fullmatch(r"\d+(?:\.\d+)+",row["version"]), "invalid guest tool inventory")
        runtime=site.get("compiler_rt")
        if runtime:
            need(all(re.fullmatch("[0-9a-f]{64}", runtime[k]) for k in ("rpm_sha256", "archive_sha256"))
                 and Path(runtime["guest_path"]).is_absolute(), "invalid compiler-rt inventory")
            if runtime.get("rpm"):
                need(sha(Path(runtime["rpm"])) == runtime["rpm_sha256"], "compiler-rt RPM digest differs")
        profiles = list((ROOT/"workflow/v1/profiles").glob("*.json"))
        need(profiles,"no bundled package profiles")
        for profile in profiles:
            load(profile)
        with TemporaryDirectory(dir=directory) as tmp:
            vendor(Path(tmp))
            suite = unittest.defaultTestLoader.discover(str(ROOT/"tests"),"test_*.py")
            for path in sorted([*(ROOT/"workflow/v1").glob("*_selftest.py"),
                                *(ROOT/"tests").glob("*_selftest.py")]):
                def run_standalone(script=path):
                    result = subprocess.run([sys.executable, "-B", script], text=True, capture_output=True)
                    need(result.returncode == 0, f"{script.name} failed\n{result.stdout}{result.stderr}")
                suite.addTest(unittest.FunctionTestCase(run_standalone, description=path.name))
            result = unittest.TextTestRunner(stream=sys.stderr,verbosity=1).run(suite)
            need(result.testsRun and result.wasSuccessful() and not result.skipped,"selftest failed or tests skipped")
        print(json.dumps({"stage":"selftest","status":"PASS","tests":result.testsRun,
                          "profiles":len(profiles),"host_tools":len(roles),"skipped":len(result.skipped)}))
        return 0
    except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError) as error:
        print("selftest: "+str(error), file=sys.stderr)
        print(json.dumps({"stage":"selftest","status":"NO-GO"}))
        return 1
