"""Admission for exact RPM sets and the archived GBS build configuration."""
from pathlib import Path
import shutil
import subprocess

from rpm_temp import GUEST_RPM_MACRO, guest_rpm_mount, rpm_args
from provenance import need, read, sha, write


def manifest():
    return read(Path(__file__).resolve().parents[2]/"LOCKED_DEPENDENCY_MANIFEST.json")


def rpm_set(lock, group):
    names = lock["groups"][group]
    return {name+".rpm": lock["rpms"][name] for name in names}


def inputs(lock, package, root):
    for relative, expected in lock["inputs"][package].items():
        need(sha(root/relative)==expected, f"locked package input changed: {relative}")
    need(sha(root/"approved-gbs.conf")==lock["gbs"]["approved_config_sha256"], "unapproved GBS config")


def repository(lock, root, group):
    folder = root/group
    dist = root/"tizen_locked.conf"
    need(sha(dist)==lock["gbs"]["buildconf_sha256"], "locked GBS buildconf changed")
    expected = rpm_set(lock, group)
    actual = {f.name: f for f in folder.glob("*.rpm")}
    need(actual.keys()==expected.keys(), "offline RPM inventory differs")
    for name, file in actual.items():
        need(file.is_file() and not file.is_symlink() and sha(file)==expected[name], f"offline RPM SHA changed: {name}")
    need((folder/"repodata/repomd.xml").is_file(), "offline repository metadata missing")
    return folder, dist


def prepare(lock, source, dist, output):
    need(sha(dist)==lock["gbs"]["buildconf_sha256"], "unapproved build configuration")
    output.mkdir()
    shutil.copyfile(dist,output/"tizen_locked.conf")
    for group in lock["groups"]:
        folder=output/group
        folder.mkdir()
        for name,digest in rpm_set(lock, group).items():
            raw = source/digest/name
            need(sha(raw)==digest, f"missing or changed approved dependency: {name}")
            subprocess.run(rpm_args("-K","--nosignature",raw),check=True,stdout=subprocess.DEVNULL)
            try:
                (folder/name).hardlink_to(raw)
            except OSError:
                shutil.copy2(raw,folder/name)
        subprocess.run(["createrepo_c","--quiet",folder],check=True)
        repository(lock,output,group)
    write(output/"REPOSITORY.json",{"status":"PASS","offline_only":True,"groups":{k:len(v) for k,v in lock["groups"].items()}})


def installed(worker, group, lock):
    argv = ["bwrap", "--unshare-all", "--ro-bind", worker, "/", "--tmpfs", "/tmp",
            *guest_rpm_mount(), "/usr/bin/rpm", *GUEST_RPM_MACRO, "-qa"]
    actual = subprocess.check_output(argv,text=True).splitlines()
    need(sorted(actual)==lock["groups"][group], f"installed dependency closure differs from locked {group}")
    return sorted(actual)
