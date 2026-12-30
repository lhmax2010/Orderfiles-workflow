"""Build a single staged package in a fresh isolated ARMv7l GBS worker."""
from configparser import ConfigParser
from pathlib import Path
import re
import os
import shutil
import subprocess

from rpm_temp import rpm_args
from provenance import descriptor, need, sha, write


def available(path):
    disk = shutil.disk_usage(path).free
    memory = int(re.search(r"^MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text(), re.M)[1])
    pressure = float(re.search(r"^full .*?avg60=(\S+)", Path("/proc/pressure/io").read_text(), re.M)[1])
    return {"available_gib": disk / 2**30, "memory_kib": memory, "io_full_avg60": pressure}


def checked_resources(path):
    observed = available(path)
    need(observed["available_gib"] >= 50 and observed["memory_kib"] >= 10*1024**2
         and observed["io_full_avg60"] <= 20, f"shared resource admission blocked: {observed}")
    return observed


def prepare_config(approved, lane):
    ephemeral = lane/"tmp"
    ephemeral.mkdir()
    actual = re.sub(r"(?m)^tmpdir\s*=.*$", f"tmpdir = {ephemeral}", approved.read_text())
    actual = re.sub(r"(?m)^buildroot\s*=.*$", f"buildroot = {lane/'unused'}", actual)
    result = lane/"gbs.conf"
    result.write_text(actual)
    config = ConfigParser(interpolation=None)
    config.read(result)
    profile = config["general"]["profile"].removeprefix("profile.")
    need(re.fullmatch(r"[A-Za-z0-9_-]+", profile), "invalid GBS profile")
    return result, profile


def seed_cache(cache, destination):
    if cache is None:
        return
    copied = set()
    for line in (cache/"SHA256SUMS").read_text().splitlines():
        expected, name = line.split(maxsplit=1)
        rel = Path(name)
        need(not rel.is_absolute() and ".." not in rel.parts and rel.suffix==".rpm" and rel not in copied,
             "invalid cache inventory entry")
        source, target = cache/rel, destination/rel
        need(source.resolve().is_relative_to(cache.resolve()) and sha(source)==expected, "dependency RPM cache changed")
        subprocess.run(rpm_args("-K","--nosignature",source), stdout=subprocess.DEVNULL,check=True)
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(source,target)
        copied.add(rel)


def build(staging, spec, lane, approved, cache, macros, packages, *, debuginfo=False, timeout=900, offline=None, architecture="armv7l"):
    """The caller owns both shared locks for build, evidence extraction and worker retirement."""
    lane.mkdir(parents=True,exist_ok=True)
    need(architecture in ("armv7l", "aarch64"), "unsupported GBS architecture")
    root = lane/"GBS-ROOT"
    root.mkdir()
    status = checked_resources(lane)
    actual, profile = prepare_config(approved, lane)
    arguments = [flag for name, value in macros for flag in ("--define", f"{name} {value}")]
    nvr = subprocess.check_output(["rpmspec","--target",architecture,*arguments,
        "-q","--srpm","--qf","%{NAME}-%{VERSION}-%{RELEASE}",spec],text=True).strip()
    need(re.fullmatch(r"[A-Za-z0-9_.+-]+",nvr), "invalid package NVR")
    src = root/"local/sources"/profile/nvr
    shutil.copytree(staging/"packaging",src,copy_function=os.link)
    need(not (cache and offline), "choose an offline repository or a legacy cache")
    seed_cache(cache,root/"local/cache")
    subprocess.run(["git","init","-q",staging],check=True)
    subprocess.run(["git","-C",staging,"add","packaging"],check=True)
    subprocess.run(["git","-C",staging,"-c","user.name=Orderfile Research","-c","user.email=orderfile-builder",
                    "commit","-qm","Stage admitted package sources"],check=True)
    write(lane/"BUILD_INPUTS.json", {"config":descriptor(actual),"approved_config":descriptor(approved),
          "cache_inventory":descriptor(cache/"SHA256SUMS") if cache else None,
          "source":list(map(descriptor,sorted(src.iterdir()))),"resource_admission":status,
          "macros":dict(macros),"debuginfo_requested":debuginfo,
          "offline_repository":str(offline[0]) if offline else None,
          "offline_buildconf":descriptor(offline[1]) if offline else None})
    command = ["gbs","-c",actual,"build","-A",architecture,"--include-all","-B",root,"--style","tar","--threads","1",
               *([] if debuginfo else ["--disable-debuginfo"]),*arguments]
    if offline:
        command.extend(["--skip-conf-repos","-R",offline[0],"-D",offline[1]])
    write(lane/"GBS_ARGV.json",list(map(str,command)))
    with (lane/"gbs.log").open("w") as log:
        result=subprocess.run(["/usr/bin/time","-v","-o",lane/"time.txt","timeout",str(timeout),*command],
                              cwd=staging,stdout=log,stderr=subprocess.STDOUT)
    need(result.returncode==0,f"GBS failed with exit {result.returncode}: {lane/'gbs.log'}")
    repo=root/"local/repos"/profile/architecture/"RPMS"
    output=lane/"rpms"
    output.mkdir()
    for file in sorted(repo.glob(f"*.{architecture}.rpm")):
        (output/file.name).hardlink_to(file)
    named={}
    for file in output.iterdir():
        name=subprocess.check_output(rpm_args("-qp","--qf","%{NAME}",file),text=True)
        need(name not in named,f"ambiguous RPM package {name}")
        named[name]=file
    need(set(packages) <= named.keys(),"required RPM missing")
    worker=root/f"local/BUILD-ROOTS/scratch.{architecture}.0"
    need(worker.is_dir() and not worker.is_symlink(),"fresh GBS worker missing")
    write(lane/"BUILD_OUTPUTS.json", {"status":"PASS","rpms":{n:descriptor(v) for n,v in named.items()},
                                     "worker":str(worker)})
    return worker,named


def unpack(rpm, directory):
    directory.mkdir(parents=True, exist_ok=True)
    with subprocess.Popen(["rpm2cpio",rpm],stdout=subprocess.PIPE) as source:
        subprocess.run(["cpio","-idm","--quiet","--no-absolute-filenames"],cwd=directory,stdin=source.stdout,check=True)
        need(source.wait()==0,"RPM expansion failed")
