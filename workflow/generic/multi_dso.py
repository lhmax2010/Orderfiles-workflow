"""Bind one process collection to independent, strict ARM package workflows."""
import argparse
from collections import Counter
from dataclasses import dataclass
import fcntl
from pathlib import Path
import subprocess
import sys

from capture import observe_profile, process_start
from core import dso_filename, Inputs
from entry_profile import parse_entry
from identity import ELF, image
from package_capture import environment, qemu_args
from package_inputs import package_inputs
from provenance import artifact, descriptor, need, read, sha, write
from release_validator import loader_provider

SCHEMA = "arm-orderfile-package-v3"
COLLECTION = "arm-orderfile-process-collection-v1"
PIPELINE_ERRORS = (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError)


@dataclass(frozen=True)
class Load:
    soname: str
    build_id: str
    bias: int
    segments: tuple
    architecture: str = "armv7l"

    def owns(self, pc):
        offset = (pc & ~1) - self.bias
        # ARM/Thumb LR follows the patched four-byte BL/BLX instruction.
        return any(address <= offset - 4 and offset <= address + size
                   for address, _, size in self.segments)


def split_entry(events, loads, marker_expected):
    """Use physical ownership first, then check the recorder's asserted Build ID."""
    sequences = {load.soname: [] for load in loads}
    need(all(load.build_id for load in loads) and len(sequences) == len(loads) and len({load.build_id for load in loads}) == len(loads),
         "duplicate Entry load or Build ID")
    widths = {load.architecture for load in loads}
    need(len(widths) == 1 and widths <= {"armv7l", "aarch64"}, "inconsistent process architecture")
    max_pc = 2 ** (64 if widths == {"aarch64"} else 32) - 1
    previous_phase = 0
    seen = set()
    for ordinal, event in enumerate(events):
        pc, phase = event["pc"], event["phase"]
        need(event.keys() == {"ordinal", "pc", "phase", "build_id"} and event["ordinal"] == ordinal
             and type(pc) is int and 4 <= pc <= max_pc and (widths != {"aarch64"} or pc % 4 == 0)
             and type(phase) is int
             and previous_phase <= phase <= int(marker_expected) and pc & ~1 not in seen,
             "invalid, repeated or out-of-order Entry event")
        owners = [load for load in loads if load.owns(pc)]
        need(len(owners) == 1, "Entry address is outside proven loads or has ambiguous ownership")
        owner, = owners
        need(event["build_id"] == owner.build_id, "Entry event Build ID differs from its address owner")
        sequences[owner.soname].append((phase, pc, (pc & ~1) - owner.bias))
        seen.add(pc & ~1)
        previous_phase = phase
    return sequences


def split_entry_files(output, pid, process, loads, marker_expected):
    """Export strict v1 offsets from one checked, complete process stream."""
    need(process["pid"] == pid and process["dropped"] == 0
         and process["phase"] == int(marker_expected), "incomplete process Entry recorder output")
    sequences = split_entry(process["events"], loads, marker_expected)
    output.mkdir()
    files = {}
    for load in loads:
        events = sequences[load.soname]
        if not events:
            # A missing target trace remains a target failure. Emit no empty v1 receipt.
            continue
        lines = [f"ENTRYv1 {pid} {load.bias:x} {len(events)} 0 {int(marker_expected)} {load.build_id}"]
        lines.extend(f"{ordinal} {phase} {pc:x} {offset:x}"
                     for ordinal, (phase, pc, offset) in enumerate(events))
        path = output / (load.soname + ".entry.trace")
        dso_filename(load.soname)
        path.write_text("\n".join([*lines, "END 0", ""]))
        files[load.soname] = descriptor(path)
    return files


def temporal_files(folder, declared, build_ids, pid):
    """Close the per-process %b-%p file inventory before selecting any trace."""
    expected = {f"{build_id}-{pid}.profraw" for build_id in build_ids}
    actual = {path.name for path in folder.glob("*.profraw")}
    need(actual == expected and declared.keys() == set(build_ids),
         "unexpected or missing Temporal module profile")
    results = {bid: artifact(folder, desc).resolve(strict=True) for bid, desc in declared.items()}
    need(all(path.parent == folder and path.name == f"{bid}-{pid}.profraw"
             for bid, path in results.items()), "Temporal filename/provider mismatch")
    return results


def collect_process(qemu, runtime, library_dirs, workload, out, mode, expected_sha):
    """Run one real workload; a caller must supply and bind the recorder's provider inventory."""
    need(mode in ("g", "n") and library_dirs and workload, "invalid shared capture command")
    out = out.resolve()
    out.mkdir()
    setting = (f"ORDERFILE_ENTRY_PROCESS_PATH={out/'entry-process.json'}" if mode == "g"
               else f"LLVM_PROFILE_FILE={out}/%b-%p.profraw")
    argv = [*qemu_args(qemu, runtime, library_dirs[0], library_dirs[1:]),
            "-E", "LD_DEBUG=libs", "-E", setting, *workload]
    stdout, loader = out/"stdout", out/"loader.log"
    with stdout.open("xb") as output, loader.open("xb") as logs:
        child = subprocess.Popen(argv, stdout=output, stderr=logs, env=environment())
        try:
            ticks = process_start(child.pid)
            need(child.wait(timeout=90) == 0, "shared QEMU workload failed")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
    need(sha(stdout) == expected_sha, "shared QEMU workload differs from the baseline oracle")
    files = ([out/"entry-process.json"] if mode == "g" else sorted(out.glob("*.profraw")))
    need(files and all(f.is_file() and f.stat().st_size for f in files), "shared process recorder output is missing")
    return {"pid": child.pid, "start_ticks": ticks, "loader": descriptor(loader),
            "stdout": descriptor(stdout), "workload_argv": list(map(str, workload)),
            "oracle_sha256": expected_sha, "files": list(map(descriptor, files))}


def training_load(inputs, row, loader):
    path = inputs.training.get("runtime_elf", inputs.training["elf"])
    expected_id = inputs.profile.build_id
    need(row["build_id"] == expected_id and image(path, 3)[0] == expected_id
         and row["elf_sha256"] == sha(path), "Training provider Build ID or bytes differ")
    loader_provider(loader, inputs.name, path)
    bias = row["bias"]
    need(type(bias) is int and 0 < bias < 2**32 and bias % 4096 == 0, "invalid Entry load bias")
    elf = ELF(path)
    try:
        segments = tuple(elf.exec_segments)
    finally:
        elf.data.close()
    need(segments and all(bias + start + size <= 2**32 for start, _, size in segments),
         "executable mappings escape ARM32 address space")
    return Load(inputs.name, expected_id, bias, segments)


def check_manifest(path):
    spec = read(path)
    need(spec.keys() == {"schema", "collector", "capture", "workloads", "oracle", "phase_event", "targets"}
         and spec["schema"] == SCHEMA and spec["collector"] in ("g", "n"), "invalid v3 package manifest")
    unique_workloads(spec["workloads"])
    capture = artifact(path.parent, spec["capture"])
    modules = {}
    for target in spec["targets"]:
        need(target.keys() == {"soname", "package"}, "invalid v3 target")
        soname = dso_filename(target["soname"])
        need(soname not in modules, "duplicate v3 SONAME")
        package = artifact(path.parent, target["package"])
        manifest, contract = package_inputs(package)
        inputs = Inputs(manifest, package=package)
        oracle_evidence = [row["sha256"] for row in contract["oracle"].get("evidence", [])]
        need(inputs.name == soname and inputs.profile.collector == spec["collector"]
             and contract["workloads"] == spec["workloads"] and contract["phase_event"] == spec["phase_event"]
             and contract["oracle"]["argv"] == spec["oracle"]["argv"]
             and contract["oracle"]["expected_stdout_sha256"] == spec["oracle"]["expected_stdout_sha256"]
             and oracle_evidence == spec["oracle"]["evidence_sha256"], "v3 target or common workload/oracle differs")
        modules[soname] = inputs
    need(len(modules) >= 2 and len({i.profile.build_id for i in modules.values()}) == len(modules),
         "v3 requires unique target SONAMEs and Training Build IDs")
    return spec, capture, modules


def unique_workloads(rows):
    workloads = {row["scenario"]: row for row in rows}
    need(workloads and len(workloads) == len(rows), "duplicate or missing workload scenario")
    return workloads


def verify_collection(spec, capture, targets):
    collection = read(capture)
    need(collection.keys() == {"schema", "collector", "phase_event", "runs"}
         and collection["schema"] == COLLECTION and collection["collector"] == spec["collector"]
         and collection["phase_event"] == spec["phase_event"], "invalid shared process collection")
    workloads = unique_workloads(spec["workloads"])
    expected = {(scene, rep) for scene, w in workloads.items() for rep in range(1, w["repetitions"] + 1)}
    runs = collection["runs"]
    need(Counter((row["scene"], row["repeat"]) for row in runs) == Counter(expected)
         and len({(row["pid"], row["start_ticks"]) for row in runs}) == len(runs),
         "missing, duplicate or undeclared process observations")
    evidence = []
    used_raw = set()
    marker = spec["phase_event"]["kind"] == "MARKER"
    for row in runs:
        pid, ticks = row["pid"], row["start_ticks"]
        need(type(pid) is int and pid > 0 and type(ticks) is int and ticks > 0,
             "invalid shared process identity")
        loader_path = artifact(capture.parent, row["loader"])
        loader = loader_path.read_text()
        result = artifact(capture.parent, row["stdout"])
        need(row["oracle_sha256"] == spec["oracle"]["expected_stdout_sha256"] == row["stdout"]["sha256"]
             and row["workload_argv"] == workloads[row["scene"]]["argv"]
             and row["loads"].keys() == targets.keys(), "process workload, oracle or provider inventory differs")
        evidence.append(descriptor(result))
        if spec["collector"] == "g":
            raw = artifact(capture.parent, row["entry"])
            process = read(raw)
            need(process.keys() == {"pid", "start_ticks", "dropped", "events", "phase"}
                 and process["pid"] == pid and process["start_ticks"] == ticks and process["dropped"] == 0
                 and process["phase"] == int(marker) and process["events"], "incomplete process Entry recorder output")
            loads = [training_load(obj, row["loads"][name], loader) for name, obj in targets.items()]
            by_target = split_entry(process["events"], loads, marker)
            evidence.append(descriptor(raw))
        else:
            folder = (capture.parent / row["raw_dir"]).resolve(strict=True)
            raw_files = temporal_files(folder, row["profiles"], [i.profile.build_id for i in targets.values()], pid)
        for name, obj in targets.items():
            matched = [(raw, record) for raw, record in obj.profile.paths
                       if (record["scene"], record["repeat"]) == (row["scene"], row["repeat"])]
            need(len(matched) == 1, "target capture does not bind this process run")
            (raw, record), = matched
            need(raw not in used_raw and record["pid"] == pid and record["start_ticks"] == ticks
                 and record["oracle_sha256"] == row["oracle_sha256"]
                 and artifact(obj.profile.files["capture"].parent, record["loader"]).resolve() == loader_path.resolve(),
                 "target capture reuses a file or differs from the process observation")
            used_raw.add(raw)
            evidence.append(descriptor(raw))
            bid = obj.profile.build_id
            load = row["loads"][name]
            if spec["collector"] == "g":
                _, bias, parsed = parse_entry(raw.read_text(), pid, bid, marker_expected=marker)
                need(bias == load["bias"] and parsed == by_target[name],
                     "target Entry trace differs from the verified process partition")
            else:
                runtime = obj.training.get("runtime_elf", obj.training["elf"])
                loader_provider(loader, name, runtime)
                need(load["build_id"] == bid and load["elf_sha256"] == sha(runtime)
                     and raw.resolve() == raw_files[bid], "Temporal trace differs from its loaded provider")
                weight, trace = observe_profile(obj.profdata, raw, bid)
                need(weight == 1 and trace, "Temporal module lost its independent process trace")
        evidence.append(descriptor(loader_path))
    return evidence


def run_targets(targets, output, action):
    rows = {}
    for name, target in targets.items():
        lane = output / name
        lane.mkdir()
        try:
            rows[name] = action(target, lane)
        except PIPELINE_ERRORS as error:
            rows[name] = {"status": "BLOCKED", "selection": "BASELINE",
                          "artifact": descriptor(target.release["elf"]), "reason": str(error)}
        write(lane / "TARGET.json", rows[name])
    return rows


def execute_pipeline(target, lane, options):
    source = Path(__file__).parent
    generation = lane / "generation-run"
    steps = [[source / "core.py", "generate", "--package-manifest", target.package, "--out", generation]]
    if options.gbs_config:
        offline = ["--offline-repo", options.offline_repo, "--offline-buildconf", options.offline_buildconf]
        locks = [arg for lock in options.lock for arg in ("--lock", lock)]
        steps += [[source / "gbs_replay.py", "--package", target.package, "--generation", generation,
                   "--lane", lane / "gbs", "--gbs-config", options.gbs_config, "--nonblocking-lock", *locks, *offline],
                  [source / "release_validator.py", "--package", target.package, "--generation", generation,
                   "--rpm-dir", lane / "gbs/rpms", "--out", lane / "validated", "--assets", options.assets]]
    for index, step in enumerate(steps):
        with (lane / f"step-{index}.log").open("xb") as log:
            subprocess.run([sys.executable, "-B", *step], stdout=log, stderr=subprocess.STDOUT,
                           check=True, timeout=1200 if index == 1 else 300)
    if not options.gbs_config:
        return {"status": "PARTIAL", "selection": "BASELINE", "generation": descriptor(generation / "active.json")}
    valid = lane / "validated/VALIDATION.json"
    need(read(valid)["status"] == "PASS", "target release validation incomplete")
    return {"status": "PASS", "selection": "CANDIDATE", "validation": descriptor(valid)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--gbs-config", type=Path)
    parser.add_argument("--assets", type=Path)
    parser.add_argument("--offline-repo", type=Path)
    parser.add_argument("--offline-buildconf", type=Path)
    parser.add_argument("--lock", action="append", default=[], type=Path)
    options = parser.parse_args()
    if options.gbs_config and not (options.assets and options.lock and options.offline_repo and options.offline_buildconf):
        parser.error("GBS replay requires explicit assets, shared locks, and the frozen dependency repository/config")
    path = options.manifest.resolve()
    options.out.mkdir()
    with (options.out / ".multi-dso.lock").open("xb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            manifest_identity = descriptor(path)
            spec, capture, targets = check_manifest(path)
            capture_identity = descriptor(capture)
            evidence = verify_collection(spec, capture, targets)
            rows = run_targets(targets, options.out, lambda target, lane: execute_pipeline(target, lane, options))
            need(descriptor(path) == manifest_identity and descriptor(capture) == capture_identity
                 and all(sha(Path(row["path"])) == row["sha256"] for row in evidence),
                 "shared collection changed before final publication")
            status = "PASS" if all(r["status"] == "PASS" for r in rows.values()) else "PARTIAL"
            write(options.out / "MULTI_DSO.json", {"status": status, "targets": rows,
                  "manifest": manifest_identity, "capture": capture_identity, "evidence": evidence})
            return int(any(r["status"] == "BLOCKED" for r in rows.values()))
        except PIPELINE_ERRORS as error:
            write(options.out / "MULTI_DSO.json", {"status": "BLOCKED", "reason": str(error)})
            return 1


if __name__ == "__main__":
    raise SystemExit(main())
