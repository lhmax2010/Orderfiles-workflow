"""Validate a single-target package envelope without package-specific dispatch."""

from hashlib import sha256
from pathlib import PurePosixPath
import re

import subprocess

from provenance import artifact, need, read

SCHEMA = "arm-orderfile-package-v1"


def phase_policy(value):
    need(isinstance(value, dict) and value.get("kind") in ("NONE", "MARKER"), "invalid phase_event")
    if value["kind"] == "NONE":
        need(set(value) == {"kind"}, "NONE forbids a marker")
        return None
    marker = value.get("symbol")
    need(set(value) == {"kind", "symbol"} and isinstance(marker, str) and marker
         and not any(c.isspace() for c in marker), "invalid explicit marker")
    return marker


def arguments(value):
    return isinstance(value, list) and bool(value) and all(
        isinstance(item, str) and item and "\0" not in item for item in value
    )


def package_inputs(path):
    data = read(path)
    required = {"schema", "package", "target", "install_path", "workloads", "oracle", "phase_event"}
    need(required <= data.keys() <= required | {"release_validation"}
         and data["schema"] == SCHEMA, "unknown package manifest schema or multiple targets")
    need(isinstance(data["package"], str) and data["package"], "missing package identity")
    manifest = artifact(path.parent, data["target"])
    target = read(manifest)
    install = PurePosixPath(data["install_path"])
    need(install.is_absolute() and ".." not in install.parts and install.name == target["dso_name"],
         "installation path must bind the target SONAME")
    need(bool(data["workloads"]) and isinstance(data["workloads"], list)
         and all(set(w) == {"scenario", "argv", "repetitions"} and arguments(w["argv"])
                 and isinstance(w["scenario"], str) and w["scenario"] and type(w["repetitions"]) is int
                 and w["repetitions"] > 0 for w in data["workloads"]), "invalid workload")
    need(len({w["scenario"] for w in data["workloads"]}) == len(data["workloads"]), "duplicate workload")
    oracle = data["oracle"]
    need({"argv", "expected_stdout_sha256"} <= oracle.keys() <= {"argv", "expected_stdout_sha256", "evidence"}
         and arguments(oracle["argv"])
         and isinstance(oracle["expected_stdout_sha256"], str)
         and len(oracle["expected_stdout_sha256"]) == 64
         and set(oracle["expected_stdout_sha256"]) <= set("0123456789abcdef")
         and oracle["argv"].count("{artifact}") == 1, "invalid oracle")
    oracle_evidence = oracle.get("evidence", [])
    need(isinstance(oracle_evidence, list), "oracle evidence must be an artifact list")
    for desc in oracle_evidence:
        artifact(path.parent, desc)
    validation = data.get("release_validation")
    if validation is not None:
        keys = {"link_policy", "map_paths", "lld_sha256", "deployment"}
        need(keys <= validation.keys() <= keys | {"baseline_replay_map"}
             and validation["link_policy"] in {"explicit-off", "captured-defaults"}
             and validation["map_paths"] in {"exact", "archive-paths"}
             and re.fullmatch(r"[0-9a-f]{64}", validation["lld_sha256"]), "invalid Release validation policy")
        artifact(path.parent, validation["deployment"])
        if "baseline_replay_map" in validation:
            artifact(path.parent, validation["baseline_replay_map"])
    phase_policy(data["phase_event"])
    need(target["profile"].get("phase_event") == data["phase_event"]
         and target["profile"].get("workloads") == [
             {"scenario": w["scenario"], "repetitions": w["repetitions"]} for w in data["workloads"]
         ], "package workload or phase differs from the target capture contract")
    return manifest, data

def run_oracle(contract, artifact_path, output):
    """The package adapter owns the dynamic oracle. Bind its actual output to the contract."""
    argv = [str(artifact_path) if arg == "{artifact}" else arg for arg in contract["argv"]]
    result = subprocess.run(argv, check=False, capture_output=True)
    (output / "package-oracle.stdout").write_bytes(result.stdout)
    (output / "package-oracle.stderr").write_bytes(result.stderr)
    need(result.returncode == 0 and sha256(result.stdout).hexdigest() == contract["expected_stdout_sha256"],
         "package dynamic oracle failed or its output changed")
    return result.stdout
