"""Resolve the checked package-adapter registry and validate its contract."""
from importlib import import_module
from pathlib import Path, PurePosixPath
import re
import sys

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO), str(REPO / "workflow/generic")]
from package_inputs import phase_policy
from provenance import need, read

FUNCTIONS = ("stage_source", "source_evidence", "program", "libraries",
             "workload_set", "workload", "oracle_result")
NAME = re.compile(r"[a-z][a-z0-9_]*")
SCENARIO = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*")


def registry(path=REPO / "packages/adapter_registry.json"):
    config = read(path)
    need(set(config) == {"schema", "adapters"} and config["schema"] == "common-package-adapters-v1",
         "invalid package adapter registry")
    table = config["adapters"]
    need(isinstance(table, dict) and table and all(NAME.fullmatch(name) and
         module == f"packages.{name}.fresh_adapter" for name, module in table.items()),
         "invalid package adapter registration")
    return table


def validate_adapter(name, adapter):
    need(adapter.NAME == name and all(callable(getattr(adapter, item, None)) for item in FUNCTIONS),
         "incomplete package adapter contract")
    for key in ("SONAME", "TARGET", "EVIDENCE"):
        value = getattr(adapter, key, None)
        need(isinstance(value, str) and value and value not in (".", "..") and PurePosixPath(value).name == value,
             f"invalid package adapter {key}")
    install = PurePosixPath(adapter.INSTALL_PATH)
    need(install.is_absolute() and ".." not in install.parts and install.name == adapter.SONAME,
         "package adapter installation path differs from SONAME")
    need(not hasattr(adapter, "validation_workloads") or callable(adapter.validation_workloads),
         "invalid package validation workloads")
    phase_policy(adapter.PHASE)
    need(adapter.LINK_POLICY in ("explicit-off", "captured-defaults"), "invalid package link policy")
    return adapter


def adapter_for(name):
    table = registry()
    need(name in table, "unknown package adapter")
    return validate_adapter(name, import_module(table[name]))


def workloads_for(adapter, assets, *, evaluation=False):
    items = adapter.workload_set(assets)
    if evaluation and hasattr(adapter, "validation_workloads"):
        items = [*items, *adapter.validation_workloads(assets)]
    need(isinstance(items, list) and items and all(
        isinstance(item, dict) and isinstance(item.get("scenario"), str) and SCENARIO.fullmatch(item["scenario"])
        and type(item.get("repetitions")) is int and item["repetitions"] > 0 for item in items),
        "invalid package workload")
    need(len({item["scenario"] for item in items}) == len(items), "duplicate package workload")
    return items


def staged_role(adapter, role, inputs, lane):
    stage, spec, macros, packages = adapter.stage_source(role, inputs, lane)
    need(stage.is_dir() and stage.resolve().is_relative_to(lane.resolve()) and spec.is_file() and
         spec.resolve().is_relative_to(stage.resolve()), "package source escapes the isolated role")
    need(packages and len(set(packages)) == len(packages) and all(
        isinstance(name, str) and SCENARIO.fullmatch(name) for name in packages), "invalid expected package outputs")
    return stage, spec, macros, packages


def role_files(adapter, output):
    evidence = output / "usr/share" / adapter.EVIDENCE
    target = output / PurePosixPath(adapter.INSTALL_PATH).parent.relative_to("/") / adapter.TARGET
    executable = adapter.program(output, evidence)
    need(evidence.is_dir() and target.is_file() and executable.is_file() and
         all(path.resolve().is_relative_to(output.resolve()) for path in (evidence, target, executable)),
         "missing or unowned package role artifact")
    return evidence, target, executable
