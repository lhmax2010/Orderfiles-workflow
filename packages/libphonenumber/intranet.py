"""Stage approved fresh phone inputs and seal observed GBS dependency repositories."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO / "workflow/generic"), str(REPO / "tools/package-capture")]
from offline_gbs import prepare as prepare_repository
from prepare import prepare
from provenance import need, read, sha, write
from runner import target_tools, tool_paths

GROUPS = ("source", "replay")
RPM_NAME = re.compile(r"[A-Za-z0-9_.+~-]+\.(armv7l|noarch)")


def initialize(package, config, tools, assets):
    prepare(package, assets)
    shutil.copy2(config, assets / "approved-gbs.conf")
    (assets / "bin").mkdir()
    for target in tool_paths(assets).values():
        source = (tools / target.name).resolve(strict=True)
        need(source.is_file() and bool(source.stat().st_mode & 0o111), f"not executable: {source.name}")
        shutil.copy2(source, target)
    for key in ("profdata", "lld", "objdump"):
        tool = tool_paths(assets)[key]
        version = subprocess.check_output([tool, "--version"], text=True, timeout=15)
        need(re.search(r"\b22\.1\.8\b", version), f"{tool.name} is outside the LLVM 22.1.8 experiment")
    write(assets / "PHONE_STAGING.json", {"status": "PASS", "scope": "SOURCE_STAGING_ONLY",
        "config_sha256": sha(assets / "approved-gbs.conf"),
        "tools": {tool.name: sha(tool) for tool in tool_paths(assets).values()}})


def rpm_groups(installed, repository):
    groups, checksums = {}, {}
    for role in GROUPS:
        names = (installed / (role + ".txt")).read_text().splitlines()
        need(names and len(set(names)) == len(names) and all(RPM_NAME.fullmatch(name) for name in names),
             f"invalid or incomplete observed {role} package inventory")
        groups[f"libphonenumber-{role}"] = sorted(names)
        for name in names:
            file = repository / (name + ".rpm")
            need(file.is_file() and not file.is_symlink(), f"missing approved RPM: {file.name}")
            digest = sha(file)
            if name not in checksums:
                observed = subprocess.check_output(["rpm", "-qp", "--qf",
                    "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}", file], text=True, timeout=15)
                need(observed == name, f"RPM metadata differs from inventory: {name}")
            checksums[name] = digest
    return groups, checksums


def freeze(assets, installed, rpms, guest, buildconf, output):
    need(not output.exists(), "use a new dependency output directory")
    tools = target_tools(guest)
    for file in (installed / "source.txt", installed / "replay.txt"):
        need(file.is_file() and not file.is_symlink(), "actual dependency observations missing")
    groups, checksums = rpm_groups(installed, rpms)
    config = assets / "approved-gbs.conf"
    admitted = read(assets / "PHONE_STAGING.json")
    need(admitted["status"] == "PASS" and sha(config) == admitted["config_sha256"]
         and admitted["tools"] == {p.name: sha(p) for p in tool_paths(assets).values()}, "staged input changed")
    source_receipt = assets / "libphonenumber-admission.json"
    staged = read(source_receipt)
    files = [source_receipt, *tool_paths(assets).values()]
    for mode, row in staged["roles"].items():
        directory = assets / "libphonenumber-packaging" / mode
        need({path.name for path in directory.iterdir()} == row["inventory"].keys(),
             "staged package inventory changed")
        for name, digest in row["inventory"].items():
            path = directory / name
            need(path.is_file() and not path.is_symlink() and sha(path) == digest, "staged package bytes changed")
            files.append(path)
    lock = {"schema": "phone-observed-build-lock-v1",
            "gbs": {"approved_config_sha256": sha(config), "buildconf_sha256": sha(buildconf), "arch": "armv7l"},
            "inputs": {"libphonenumber": {p.relative_to(assets).as_posix(): sha(p) for p in files}},
            "target_tools": tools, "groups": groups, "rpms": checksums,
            "origin": "CALLER_SUPPLIED_OBSERVED_GBS_INVENTORIES",
            "observation_sha256": {role: sha(installed / (role + ".txt")) for role in GROUPS}}
    output.mkdir()
    store = output / "store"
    store.mkdir()
    for name, digest in checksums.items():
        folder = store / digest
        folder.mkdir(exist_ok=True)
        shutil.copy2(rpms / (name + ".rpm"), folder / (name + ".rpm"))
    prepare_repository(lock, store, buildconf, output / "offline")
    write(output / "dependencies.json", lock)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    setup, lock = sub.add_parser("setup"), sub.add_parser("lock")
    for name in ("package", "config", "tools", "assets"):
        setup.add_argument("--" + name, required=True, type=Path)
    for name in ("assets", "installed", "rpms", "guest", "buildconf", "output"):
        lock.add_argument("--" + name, required=True, type=Path)
    args = vars(parser.parse_args())
    command = args.pop("command")
    (initialize if command == "setup" else freeze)(**args)


if __name__ == "__main__":
    main()
