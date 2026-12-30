"""Run a relocated, hash-checked fixed-input Common regression."""
import argparse
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

from gbs_replay import host_locks
from package_inputs import package_inputs
from provenance import descriptor, need, read, sha, write
from release_validator import canonical_map, archive_inputs

HERE = Path(__file__).resolve().parent


def checked_inventory(root, expected):
    need(sha(root/"INVENTORY.json") == expected, "approved inventory hash changed")
    index = read(root/"INVENTORY.json")
    need(index["schema"] == "approved-fixed-inputs-v1" and index["files"], "unknown fixed-input inventory")
    for key, entry in index["files"].items():
        rel = PurePosixPath(key)
        need(not rel.is_absolute() and ".." not in rel.parts, "unsafe fixed-input path")
        file = root/key
        need(file.resolve().is_relative_to(root) and file.is_file() and file.stat().st_size == entry["bytes"]
             and sha(file) == entry["sha256"], f"fixed input changed: {key}")
    return index["files"]


def command(step, args, out, *, timeout, env):
    argv = [str(s) for s in args]
    write(out/f"{step}.argv.json", argv)
    with (out/f"{step}.log").open("w") as handle:
        result = subprocess.run(["/usr/bin/time", "-v", "-o", out/f"{step}.time", *argv],
                                stdout=handle, stderr=subprocess.STDOUT, env=env, timeout=timeout)
    need(result.returncode == 0, f"{step} failed; see {out/f'{step}.log'}")


def case(root, label, output, locks, use_frozen_rpms=False):
    need(re.fullmatch(r"[a-zA-Z0-9-]+", label), "invalid fixed-input case")
    folder = root/"cases"/label
    package = folder/"package.json"
    manifest, contract = package_inputs(package)
    data = read(manifest)
    output.mkdir(parents=True, exist_ok=False)
    confirmed = output/"generation-run"
    validation = output/"release-validated"
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    command("generate", [sys.executable, "-B", HERE/"core.py", "generate", "--package-manifest",
                         package, "--out", confirmed], output, timeout=180, env=env)
    orders = {}
    for name in ("native.order", "release.order"):
        current = confirmed/"generation"/name
        need(sha(current) == sha(folder/"reference"/name), f"fixed Orderfile not byte-identical: {name}")
        orders[name] = descriptor(current)
    lane = output/"gbs"
    conf = output/"gbs.conf"
    temp = output/"gbs-tmp"
    temp.mkdir()
    config = (root/"gbs/approved.conf").read_text()
    config = re.sub(r"(?m)^tmpdir\s*=.*$", f"tmpdir = {temp}", config)
    config = re.sub(r"(?m)^buildroot\s*=.*$", f"buildroot = {output/'unused-root'}", config)
    conf.write_text(config)
    optional = []
    if use_frozen_rpms:
        rpms = folder/"original-rpms"
        optional = ["--frozen-linker-receipt", root/"receipts/target-ld.sha256"]
    else:
        command("gbs", [sys.executable, "-B", HERE/"gbs_replay.py", "--package", package,
                "--generation", confirmed, "--lane", lane, "--gbs-config", conf, "--rpm-cache", root/"cache",
                *[item for path in locks for item in ("--lock", path)]], output, timeout=780, env=env)
        rpms = lane/"rpms"
    with host_locks(locks):
        command("validate", [sys.executable, "-B", HERE/"release_validator.py",
            "--package", package, "--generation", confirmed, "--rpm-dir", rpms,
            "--out", validation, "--assets", root, *optional], output, timeout=360, env=env)
    maps = {}
    frozen_closure = manifest.parent/data["release"]["closure"]["path"]
    if contract["release_validation"]["map_paths"] != "exact":
        _, _, members = archive_inputs(frozen_closure)
        dirs = {obj["tu"]["build_cwd"] for obj in data["release"]["objects"] if "build_cwd" in obj["tu"]}
        cwd, = dirs
    for suffix in ("baseline", "ordered"):
        expected = folder/"reference"/suffix
        real = validation/suffix
        library = data["dso_name"]
        need(sha(real/library) == sha(expected/library), "fixed ELF differs from the actual original")
        real_map, old_map = real/"link.map",expected/"link.map"
        if (contract["release_validation"]["map_paths"] == "exact"
                or "baseline_replay_map" in contract["release_validation"]):
            need(sha(real_map) == sha(old_map), "fixed Map bytes changed")
        else:
            need(canonical_map(real_map, cwd, members) == canonical_map(old_map, cwd, members),
                 "fixed Map differs beyond captured input paths")
        maps[suffix] = {"new": descriptor(real_map), "original": descriptor(old_map),
                        "byte_identical": sha(real_map) == sha(old_map)}
    write(output/"CASE.json", {"status": "PASS", "orders": orders, "map": maps,
          "validator": descriptor(validation/"VALIDATION.json"),
          "actual_fresh_gbs_replay": not use_frozen_rpms, "fresh_training": False,
          "package": contract["package"], "soname": data["dso_name"]})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", required=True, type=Path)
    parser.add_argument("--inventory-sha256", required=True)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--case", required=True)
    parser.add_argument("--lock", required=True, type=Path, action="append")
    parser.add_argument("--verify-frozen-rpms", action="store_true")
    args = parser.parse_args()
    assets = args.assets.resolve()
    checked_inventory(assets, args.inventory_sha256)
    case(assets, args.case, args.out.resolve(), args.lock, args.verify_frozen_rpms)


if __name__ == "__main__":
    main()
