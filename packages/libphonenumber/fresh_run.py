"""Run the scoped libphonenumber GBS comparison using the approved local configuration."""
import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO / "tools/package-capture"), str(REPO / "workflow/generic")]
from adapters import adapter_for, staged_role
from arm_gate import arm_attributes, ehabi, thunks
from identity import ELF, parse_map
from core import Inputs, verify_generation
from dependencies import dependency_lock
from package_inputs import package_inputs
from gbs_package import build, checked_resources, prepare_config, unpack
from gbs_replay import host_locks
from release_validator import archive_inputs, response_policy
from intranet import initialize
from link_evidence import report as cpp_link_evidence
from provenance import artifact, descriptor, need, read, sha, write
from runner import execute, generation_inputs, process_role, rollback_check, target_tools, tool_paths

SHARED = Path.home() / "Toolchain/development"
DEFAULT_LOCKS = (SHARED / "heavy-stage.lock", SHARED / "llvm_autofdo_bolt_agent/temp/host-gbs.lock")
HOST_TOOLS = {
    "llvm-profdata": ("llvm-profdata-22", "llvm-profdata"),
    "ld.lld": ("ld.lld-22", "ld.lld"),
    "llvm-objdump": ("llvm-objdump-22", "llvm-objdump"),
    "readelf": ("readelf",),
    "qemu-arm-static": ("qemu-arm-static",),
}


@contextmanager
def admission(locks, root):
    with host_locks(locks, nonblocking=True):
        yield checked_resources(root)


def locate_tools(out, directory=None):
    out.mkdir()
    for name, candidates in HOST_TOOLS.items():
        if directory:
            expected = directory / name
            need(expected.is_file() and os.access(expected, os.X_OK), f"missing host prerequisite: {expected}")
            path = expected.resolve()
        else:
            path = None
            for command in candidates:
                found = shutil.which(command)
                if not found:
                    continue
                resolved = Path(found).resolve()
                if name.startswith("llvm-") or name == "ld.lld":
                    version = subprocess.check_output([resolved, "--version"], text=True, timeout=15)
                    if not re.search(r"\b22\.1\.8\b", version):
                        continue
                path = resolved
                break
            need(path is not None, f"install approved host prerequisite on PATH: {name}")
        (out / name).symlink_to(path)


def installed_packages(worker):
    argv = ["sudo", "-n", "/usr/sbin/chroot", worker, "/usr/bin/rpm", "-qa", "--qf",
            "%{NAME}.%{ARCH} %{EPOCH}:%{VERSION}-%{RELEASE}\n"]
    observed = subprocess.check_output(argv, text=True, timeout=60)
    pairs = [line.split(" ", 1) for line in observed.splitlines()]
    result = dict(pairs)
    need(result and len(result) == len(pairs), "missing or ambiguous installed dependency list")
    return result


def versioned_tools(worker):
    versions = {}
    for name in ("clang", "ld.lld", "llvm-profdata", "llvm-objdump"):
        argv = ["sudo", "-n", "/usr/sbin/chroot", worker, "/usr/bin/" + name, "--version"]
        version = subprocess.check_output(argv, text=True, timeout=60)
        need(re.search(r"\b22\.1\.8\b", version), f"GBS guest {name} is outside LLVM 22.1.8")
        versions[name] = version.strip()
    return {"versions": versions, "sha256": target_tools(worker)}


def freeze_repository(work, lane, buildconf, installed):
    """Seal this run's actual source dependencies for both Training and replay."""
    snapshot = work / "dependencies"
    need(not snapshot.exists(), "dependency snapshot already exists")
    with TemporaryDirectory(dir=work, prefix=".dependencies-") as temp:
        pending = Path(temp) / "snapshot"
        pending.mkdir()
        repo = pending / "repo"
        repo.mkdir()
        config = pending / "tizen-build.conf"
        shutil.copy2(buildconf, config)
        inputs = {}
        installed_keys = set(installed)
        for rpm in sorted((lane / "GBS-ROOT/local/cache").rglob("*.rpm")):
            if not rpm.is_file():
                continue
            key, ver = subprocess.check_output(["rpm", "-qp", "--qf",
                "%{NAME}.%{ARCH} %{EPOCH}:%{VERSION}-%{RELEASE}", rpm], text=True, timeout=15).split(" ", 1)
            if key not in installed_keys or installed[key] != ver:
                continue
            digest = sha(rpm)
            if key in inputs:
                need(inputs[key]["sha256"] == digest, f"conflicting RPM bytes in GBS cache: {key}")
                continue
            target = repo / rpm.name
            need(not target.exists(), "colliding RPM filenames in fresh snapshot")
            # GBS can leave root-owned RPMs in the cache. The snapshot owns separate bytes.
            shutil.copyfile(rpm, target)
            frozen = descriptor(target)
            need(frozen["sha256"] == digest, f"GBS cache changed while copying dependency: {key}")
            inputs[key] = {**frozen, "version": ver}
        need(set(inputs) == installed_keys,
             "installed dependencies missing from this GBS cache: " + ", ".join(sorted(installed_keys - inputs.keys())))
        subprocess.run(["createrepo_c", "--quiet", repo], check=True, timeout=180)
        inventory = {"buildconf": descriptor(config), "rpms": inputs,
                     "metadata": descriptor(repo / "repodata/repomd.xml")}
        for row in [inventory["buildconf"], inventory["metadata"], *inventory["rpms"].values()]:
            row["path"] = str(snapshot / Path(row["path"]).relative_to(pending))
        write(pending / "RESOLVED_REPOSITORY.json", inventory)
        pending.rename(snapshot)
        return snapshot / repo.name, snapshot / config.name


def frozen_repository(work):
    snapshot = work / "dependencies"
    data = read(snapshot / "RESOLVED_REPOSITORY.json")
    repo = snapshot / "repo"
    expected = {Path(row["path"]): row["sha256"] for row in data["rpms"].values()}
    need({*repo.glob("*.rpm")} == expected.keys(), "fresh snapshot RPM inventory changed")
    for path, digest in expected.items():
        need(not path.is_symlink() and sha(path) == digest, f"fresh dependency changed: {path.name}")
    config = snapshot / "tizen-build.conf"
    need(sha(config) == data["buildconf"]["sha256"] and
         sha(repo / "repodata/repomd.xml") == data["metadata"]["sha256"], "fresh repository receipt changed")
    return repo, config


def source_role(work, assets, adapter, role, baseline=None):
    lane = work / role
    lane.mkdir()
    stage, spec, macros, names = staged_role(adapter, role, assets, lane)
    offline = frozen_repository(work) if baseline else None
    worker, rpms = build(stage, spec, lane, assets / "approved-gbs.conf", None, macros, names, offline=offline)
    dependencies = installed_packages(worker)
    receipt = {"installed": dependencies, "toolchain": versioned_tools(worker),
               "rpms": {name: descriptor(rpm) for name, rpm in rpms.items()}}
    write(lane / "RESOLVED_BUILD.json", receipt)
    if baseline:
        frozen = read(work / "baseline/RESOLVED_BUILD.json")
        need(dependencies == frozen["installed"] and receipt["toolchain"] == frozen["toolchain"],
             "fresh Training resolved different packages or tools from Baseline")
    output = lane / "extracted"
    for name in names:
        unpack(rpms[name], output)
    admitted = process_role(adapter, role, lane, worker, output, assets, tool_paths(assets), baseline)
    admit_link(work, adapter, role, admitted, offline=offline)
    return admitted


def admit_link(work, adapter, role, admitted, *, offline=None, seal=True):
    lane = work / role
    _, flags, members = archive_inputs(Path(admitted["source"]["closure"]["path"]))
    response_policy(flags, adapter.LINK_POLICY)
    buildconf = sorted((lane / "tmp").glob("*-gbs/*.conf"))
    effective = [offline[1]] if offline else [path for path in buildconf if path.is_file()]
    ad = {"target_sha256": admitted["target"]["sha256"], "build_id": admitted["build_id"],
          "input_digests": members, "direct_object_count": len(admitted["source"]["objects"]),
          "actual_linker_response": flags, "effective_buildconf": list(map(descriptor, effective))}
    write(lane / "LINK_INPUT_ADMISSION.json", ad)
    # Record the actual configuration downloaded by GBS. Compare bytes across source roles.
    need(len(effective) == 1, "missing or ambiguous downloaded GBS buildconf")
    if role != "baseline":
        frozen = read(work / "baseline/LINK_INPUT_ADMISSION.json")["effective_buildconf"]
        need(sha(effective[0]) == frozen[0]["sha256"], "GBS buildconf changed after Baseline")
    if role == "baseline":
        cpp = cpp_link_evidence(admitted["source"], Path(admitted["guest_source_tree"]), flags, members)
        write(lane / "CPP_LINK_EVIDENCE.json", cpp)
        path = Path(admitted["target"]["path"])
        rows = parse_map(Path(admitted["source"]["map"]["path"]).read_text())
        elf = ELF(path)
        try:
            _, unwind = ehabi(elf, rows)
            veneer = thunks(elf, rows)
            write(lane / "ARM_BASELINE_VALIDATION.json", {"status": "PASS", "unwind": unwind,
                  "thunks": {key: veneer[key] for key in ("count", "bytes", "range_vs_interworking")},
                  "attributes": arm_attributes(path, tool_paths(work / "assets")["readelf"])})
        finally:
            elf.data.close()
        if seal:
            resolved = read(lane / "RESOLVED_BUILD.json")
            freeze_repository(work, lane, effective[0], resolved["installed"])


def training_role(work, assets, adapter, mode, baseline):
    lane = work / mode
    checkpoint = lane / "TRAINING_CHECKPOINT.json"
    baseline_sha = sha(work / "baseline/ROLE.json")
    if not lane.exists():
        training = source_role(work, assets, adapter, mode, baseline)
        write(checkpoint, {"baseline_sha256": baseline_sha, "mode": mode,
                           "role": descriptor(lane / "ROLE.json"),
                           "link": descriptor(lane / "LINK_INPUT_ADMISSION.json")})
        return training
    need(checkpoint.is_file(), f"unsealed Training stage, inspect {lane} before retry")
    saved = read(checkpoint)
    need(saved["mode"] == mode and saved["baseline_sha256"] == baseline_sha,
         "Training checkpoint does not bind this baseline and mode")
    verified_local(lane, saved["link"], lane / "LINK_INPUT_ADMISSION.json")
    training = read(verified_local(lane, saved["role"], lane / "ROLE.json"))
    need(training["status"] == "PASS" and training["tools"] == baseline["tools"],
         "Training checkpoint is not admitted")
    verified_local(lane, training["capture"], lane / "capture/CAPTURE.json")
    for key in ("elf", "map", "closure"):
        verified_local(lane, training["source"][key])
    return training


def opened_generation(package, out):
    manifest, _ = package_inputs(package)
    inputs = Inputs(manifest, package=package)
    return verify_generation(out, inputs, dependency_lock(inputs))



def replay_role(work, assets, locks, adapter, mode, baseline, training, *, destination=None, target_manifest=None):
    out = destination if destination is not None else work / (mode + "-workflow")
    out.mkdir(exist_ok=True)
    target = target_manifest if target_manifest is not None else out / "inputs/package.json"
    generated = out / "generation-run"
    core = REPO / "workflow/generic"
    verifier = core / "gbs_replay.py"
    options = [item for path in locks for item in ("--lock", path)]
    lane = out / "gbs"
    with admission(locks, out):
        if not target.exists():
            target = generation_inputs(assets, adapter, mode, baseline, training, out / "inputs")
        if not (generated / "active.json").exists():
            need(execute("generation", [sys.executable, "-B", core / "core.py", "generate",
                "--package-manifest", target, "--out", generated], out, 180) == 0,
                f"Generation rejected the real {mode} identities: {out/'generation.log'}")
        generation, generation_sha = opened_generation(target, generated)
        result_file = out / "WORKFLOW.json"
        if result_file.is_file():
            result = read(result_file)
            need(result["status"] == "PASS" and result["generation"]["sha256"] == generation_sha,
                 "completed workflow does not bind the current generation")
            for key in ("generation", "order", "validation", "rollback"):
                verified_local(out, result[key])
            for rpm in result["rpms"]:
                verified_local(lane, rpm)
            return result
        configuration = out / "gbs.conf"
        if not configuration.exists():
            configuration, _ = prepare_config(assets / "approved-gbs.conf", out)
        repo, dist = frozen_repository(work)
        rollback = out / "ROLLBACK.json"
        if not rollback.is_file():
            rollback_check(verifier, target, generated, out, configuration, options, baseline)
        else:
            saved = read(rollback)
            need(saved["status"] == "PASS" and saved["fallback"] == baseline["target"],
                 "rollback checkpoint does not bind the admitted baseline")
            verified_local(out, saved["log"])
    if not lane.exists():
        replay = [sys.executable, "-B", verifier, "--package", target, "--generation", generated,
                  "--lane", lane, "--gbs-config", configuration, "--nonblocking-lock",
                  "--offline-repo", repo, "--offline-buildconf", dist, *options]
        need(execute("replay", replay, out, 900) == 0, f"GBS replay failed: {out/'replay.log'}")
    publication = lane / "PUBLICATION.json"
    need(publication.is_file(), f"unsealed replay build, inspect {lane} before retry")
    linked = read(publication)
    need(linked["generation_sha256"] == generation_sha and
         linked["order_sha256"] == generation["outputs"]["release.order"],
         "replay checkpoint does not bind current generation")
    worker = lane / "GBS-ROOT/local/BUILD-ROOTS/scratch.armv7l.0"
    with admission(locks, out):
        actual = installed_packages(worker)
        previous = read(work / "baseline/RESOLVED_BUILD.json")["installed"]
        write(out / "REPLAY_DEPENDENCIES.json", {"installed": actual})
        need(all(previous.get(name) == version for name, version in actual.items()),
             "GBS replay resolved different versions of common dependencies")
        need(sha(worker / "usr/bin/ld.lld") == baseline["tools"]["ld.lld"], "GBS replay LLD differs")
        validated = out / "validated"
        validate = [sys.executable, "-B", core / "release_validator.py", "--package", target, "--generation",
                    generated, "--rpm-dir", lane / "rpms", "--out", validated, "--assets", assets]
        need(execute("validation", validate, out, 240) == 0, f"Replay validation failed: {out/'validation.log'}")
    result = {"status": "PASS", "generation": descriptor(generated / "generation/generation.json"),
              "order": descriptor(generated / "generation/release.order"),
              "validation": descriptor(validated / "VALIDATION.json"),
              "rollback": descriptor(out / "ROLLBACK.json"),
              "rpms": [descriptor(file) for file in sorted((lane / "rpms").glob("*.rpm"))]}
    write(out / "WORKFLOW.json", result)
    return result


def verified_local(root, item, expected=None):
    candidate = (root / item["path"]).resolve(strict=True)
    need(candidate.is_relative_to(root) and
         (expected is None or candidate == expected), "checkpoint input is outside its owned location")
    return artifact(root, item)


def continue_baseline(work, assets, adapter):
    """Resume the admitted baseline; never enter the baseline build path."""
    checkpoint = work / "BASELINE.json"
    previous = read(checkpoint if checkpoint.is_file() else work / "RESULT.json")
    need(previous["status"] == "PASS" and previous["scope"] == "BASELINE",
         "resume requires a completed standalone Baseline receipt")
    lane = work / "baseline"
    verified_local(work, previous["source_staging"], assets / "libphonenumber-admission.json")
    baseline = read(verified_local(work, previous["baseline"], lane / "ROLE.json"))
    need(baseline["status"] == "PASS", "baseline role was not admitted")
    host = read(assets / "PHONE_STAGING.json")
    need(host["status"] == "PASS" and sha(assets / "approved-gbs.conf") == host["config_sha256"]
         and {tool.name: sha(tool) for tool in tool_paths(assets).values()} == host["tools"],
         "staged host tools or approved configuration changed")
    for key in ("target", "program", "expected"):
        verified_local(lane, baseline[key])
    for key in ("elf", "map", "closure"):
        verified_local(lane, baseline["source"][key])
    for ref in baseline["evidence"]:
        verified_local(lane, ref)
    for file in read(lane / "runtime/RUNTIME.json")["files"]:
        verified_local(lane, file)
    resolved = read(lane / "RESOLVED_BUILD.json")
    for rpm in resolved["rpms"].values():
        verified_local(lane, rpm)
    worker = lane / "GBS-ROOT/local/BUILD-ROOTS/scratch.armv7l.0"
    need(worker.resolve(strict=True) == worker and str(worker) == baseline["owned_worker"],
         "baseline GBS worker no longer matches the admitted root")
    need(target_tools(worker) == baseline["tools"] == resolved["toolchain"]["sha256"]
         and installed_packages(worker) == resolved["installed"], "baseline installed packages or target tools changed")
    link = read(lane / "LINK_INPUT_ADMISSION.json")
    buildconf_ref, = link["effective_buildconf"]
    buildconf = verified_local(lane, buildconf_ref)
    closure = Path(baseline["source"]["closure"]["path"])
    _, flags, members = archive_inputs(closure)
    response_policy(flags, adapter.LINK_POLICY)
    need(link["build_id"] == baseline["build_id"] and link["target_sha256"] == baseline["target"]["sha256"]
         and link["actual_linker_response"] == flags and link["input_digests"] == members
         and read(lane / "ARM_BASELINE_VALIDATION.json")["status"] == "PASS",
         "baseline link or ARM receipt changed")
    if (work / "dependencies").exists():
        _, locked_config = frozen_repository(work)
        inventory = read(work / "dependencies/RESOLVED_REPOSITORY.json")["rpms"]
        need(sha(locked_config) == buildconf_ref["sha256"] and
             {name: row["version"] for name, row in inventory.items()} == resolved["installed"],
             "existing snapshot differs from baseline dependency resolution")
    else:
        freeze_repository(work, lane, buildconf, resolved["installed"])
    return baseline


def args_for(cli=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="approved source directory or its packaging directory")
    parser.add_argument("--gbs-config", type=Path)
    parser.add_argument("--resume-baseline", action="store_true", help="continue from an already admitted Baseline in --work")
    parser.add_argument("--work", type=Path, default=Path.home() / "orderfile-libphonenumber-fresh")
    parser.add_argument("--tools", type=Path, help="optional approved host tool directory; normally discovered on PATH")
    parser.add_argument("--lock", action="append", type=Path, help="host-assigned lock files, in acquisition order")
    parser.add_argument("--stage", choices=("prepare", "baseline", "all"), default="all")
    args = parser.parse_args(cli)
    if args.resume_baseline:
        if args.source or args.gbs_config or args.tools or args.stage == "prepare":
            parser.error("--resume-baseline uses the already admitted source, configuration and tools")
    elif not (args.source and args.gbs_config):
        parser.error("--source and --gbs-config are required for a fresh run")
    return args


def run(args):
    work = args.work.resolve()
    if not args.resume_baseline:
        work.mkdir(parents=True)
    receipt = work / ("CONTINUATION.json" if args.resume_baseline else "RESULT.json")
    state = {"status": "STARTED"}
    locks = args.lock if args.lock is not None else DEFAULT_LOCKS
    assets = work / "assets"
    phase = "prepare"
    try:
        if not args.resume_baseline:
            source = args.source.resolve(strict=True)
            if not (source / "libphonenumber.spec").is_file():
                source = (source / "packaging").resolve(strict=True)
            tools = work / "host-tools"
            locate_tools(tools, args.tools)
            initialize(source, args.gbs_config.resolve(strict=True), tools, assets)
        if args.stage != "prepare":
            phase = "baseline-resume" if args.resume_baseline else "baseline"
            adapter = adapter_for("libphonenumber")
            with admission(locks, work) as resources:
                write(work / f"{phase}-resources.json", resources)
                if args.resume_baseline:
                    baseline = continue_baseline(work, assets, adapter)
                else:
                    baseline = source_role(work, assets, adapter, "baseline")
            state["baseline"] = descriptor(work / "baseline/ROLE.json")
            state["baseline_reused"] = args.resume_baseline
            if not args.resume_baseline:
                write(work / "BASELINE.json", {"status": "PASS", "scope": "BASELINE",
                      "baseline": state["baseline"],
                      "source_staging": descriptor(assets / "libphonenumber-admission.json")})
            if args.stage == "all":
                for phase in ("entry", "temporal"):
                    with admission(locks, work) as resources:
                        write(work / f"{phase}-resources.json", resources)
                        training = training_role(work, assets, adapter, phase, baseline)
                    state[phase] = replay_role(work, assets, locks, adapter, phase, baseline, training)
        state["source_staging"] = descriptor(assets / "libphonenumber-admission.json")
        state.update(status="PASS", scope=args.stage.upper())
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        state.update(status="BLOCKED_OR_FAILED", stage=phase, reason=str(error))
        print(f"{phase}: {error}", file=sys.stderr)
    write(receipt, state)
    return int(state["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(run(args_for()))
