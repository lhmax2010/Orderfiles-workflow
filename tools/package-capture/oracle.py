"""Dispatch package workloads against an independently verified loader target."""
import argparse
import json
from pathlib import Path

from adapters import SCENARIO, adapter_for
from package_capture import process
from provenance import need, read, sha


def run_workloads(adapter, program, workloads, qemu, runtime, artifact, evidence, *, libraries=()):
    executable = Path(program["path"])
    need(sha(executable) == program["sha256"], "package oracle program changed")
    scenarios = [item["scenario"] for item in workloads]
    need(scenarios and all(SCENARIO.fullmatch(name) for name in scenarios) and
         len(set(scenarios)) == len(scenarios), "invalid or repeated oracle scenario")
    result = []
    for item in workloads:
        folder = evidence / item["scenario"]
        argv, verify = adapter.workload(executable, item, folder)
        process(qemu, runtime, artifact, adapter.SONAME, argv, [], folder,
                extra_libraries=libraries)
        result.append(adapter.oracle_result(item, verify()))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("config", "artifact", "evidence"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    data = read(args.config)
    qemu = Path(data["qemu"]["path"])
    need(sha(qemu) == data["qemu"]["sha256"], "package QEMU changed")
    adapter = adapter_for(data["package"])
    outcomes = run_workloads(adapter, data["program"], data["workloads"],
                             qemu, Path(data["runtime"]), args.artifact, args.evidence,
                             libraries=adapter.libraries(data))
    print(json.dumps({"scenarios": outcomes}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
