"""Verify bootstrap refusals against a retained worker, a real RPM and native link records."""
import argparse
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"workflow/v1"), str(ROOT/"workflow/generic")]
from bootstrap import equivalent, verify_freeze, verify_observation, verify_linker
from bootstrap_root import prove_payload
from provenance import descriptor, read, write


def run(base, probe):
    rejects = TestCase().assertRaisesRegex
    receipt = read(base/"BASELINE_VALIDATION.json")["links"]["libglib-2.0.so.0"]
    original, installed = (Path(receipt[k]["path"]) for k in ("elf","packaged_elf"))
    rpm, = (base/"rpms").glob("libglib-extension-kdbus-[0-9]*.rpm")
    row, = [read(f) for f in probe.glob("*.json") if read(f)["selected"]]
    observed = {**row, "deviations":[], "actual_argv":[*row["argv"],"-Map="+row["soname"]+".map",
                           "--reproduce=/tmp/common-orderfile-v1/evidence/"+row["soname"]+"/link.tar"]}
    verify_observation(observed)
    with rejects(ValueError,"OBSERVER_CHANGED"):
        verify_observation({**observed,"actual_argv":[*observed["actual_argv"],"--gc-sections"]})
    worker = base/"GBS-ROOT/local/BUILD-ROOTS/scratch.armv7l.0"
    from admission import guest_file
    tool = descriptor(guest_file(worker,"/usr/bin/ld.lld"))
    recorded = {**tool,"path":"/usr/bin/ld.lld"}
    verify_linker(worker,tool,recorded)
    with rejects(ValueError,"PRODUCT_LINKER_IDENTITY_MISMATCH"):
        verify_linker(worker,descriptor(rpm),recorded)
    with TemporaryDirectory() as temp:
        out = Path(temp)
        with rejects(ValueError,"PRE_STRIP_ELF_CHANGED"):
            equivalent({"target":descriptor(original)},{"target":descriptor(installed)},{"lib":rpm},{"lib":rpm},out)
        (out/"repo").mkdir()
        lock = out/"freeze.json"
        write(lock,{"inventory":["dependency"],"packages":{"dependency":descriptor(rpm)}})
        with rejects(ValueError,"frozen RPM closure differs"):
            verify_freeze(lock)
        root = out/"root"
        path = root/"usr/lib"/original.name
        path.parent.mkdir(parents=True)
        shutil.copyfile(installed,path)
        (path.parent/"libglib-2.0.so.0").symlink_to(path.name)
        profile = {"targets":[{"soname":"libglib-2.0.so.0","installed_variant":"kdbus"}]}
        prove_payload(profile,{"libdir":"usr/lib"},{"lib":rpm},root)
        shutil.copyfile(original,path)
        with rejects(ValueError,"INSTALLED_PAYLOAD"):
            prove_payload(profile,{"libdir":"usr/lib"},{"lib":rpm},root)
    print("PASS bootstrap real artifact mutations")


def missing_real_dependency(lock):
    """Remove one RPM from a private view of a verified ordinary-build freeze."""
    frozen = verify_freeze(lock)
    from provenance import artifact
    import os
    with TemporaryDirectory(dir=lock.parent.parent) as tmp:
        copy = Path(tmp)
        repo = copy/"repo"
        repo.mkdir()
        for record in (*frozen["packages"].values(), *frozen.get("extra", {}).values()):
            package = artifact(lock.parent, record)
            os.link(package, repo/package.name)
            record["path"] = str(repo/package.name)
        shutil.copytree(lock.parent/"repo/repodata", repo/"repodata", copy_function=os.link)
        frozen["metadata"]["path"] = str(repo/"repodata/repomd.xml")
        write(copy/"freeze.json", frozen)
        verify_freeze(copy/"freeze.json")
        removed = artifact(lock.parent, next(iter(frozen["packages"].values())))
        (repo/removed.name).unlink()
        with TestCase().assertRaisesRegex(ValueError, "frozen RPM closure differs"):
            verify_freeze(copy/"freeze.json")
        print("PASS removed one dependency from", len(frozen["inventory"]), "ordinary RPMs")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("base",type=Path)
    p.add_argument("probe",type=Path)
    p.add_argument("--freeze", type=Path)
    a = p.parse_args()
    run(a.base,a.probe)
    if a.freeze:
        missing_real_dependency(a.freeze)
