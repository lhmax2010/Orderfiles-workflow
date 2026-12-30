"""Normalize observed CMake evidence for the scoped phone shared target."""
import os
from pathlib import Path
import shlex


def require(condition, message):
    if not condition:
        raise ValueError(message)


def absolute(cwd, token):
    return Path(os.path.normpath(cwd / token))


def argument(argv, flag, required=True):
    indexes = [i for i, item in enumerate(argv) if item == flag]
    if not indexes and not required:
        return None
    require(len(indexes) == 1 and indexes[0] + 1 < len(argv)
            and not argv[indexes[0] + 1].startswith("-"), f"expected one {flag} value")
    return argv[indexes[0] + 1]


def compile_records(database, source_tree, build_tree, cmake_target):
    require(source_tree.is_absolute() and build_tree.is_absolute(), "use absolute recorded CMake roots")
    folder = build_tree / "CMakeFiles" / (cmake_target + ".dir")
    result = {}
    for row in database:
        cwd = Path(row["directory"])
        require(cwd.is_absolute() and cwd.is_relative_to(build_tree), "compile cwd outside the recorded build tree")
        argv = row.get("arguments")
        if argv is None:
            argv = shlex.split(row["command"])
        require(isinstance(argv, list) and argv and all(isinstance(x, str) and x for x in argv),
                "invalid compile argv")
        target = absolute(cwd, argument(argv, "-o"))
        relative = target.relative_to(build_tree)
        if not target.is_relative_to(folder):
            continue
        require(target.suffix == ".o", "not an object compile")
        require(argv.count("-c") == 1, "not an individual compile command")
        if "output" in row:
            require(absolute(cwd, row["output"]) == target, "compile database output differs from argv")
        source = absolute(cwd, row["file"])
        require(source.is_relative_to(source_tree) and
                sum(absolute(cwd, token) == source for token in argv if not token.startswith("-")) == 1,
                "TU is outside the source tree or disagrees with argv")
        dep = argument(argv, "-MF", required=False)
        key = relative.as_posix()
        require(key not in result, f"multiple compile records for {key}")
        result[key] = {"argv": argv, "cwd": str(cwd), "object": str(target), "source": str(source),
                       "logical_tu": source.relative_to(source_tree).as_posix(),
                       "depfile": str(absolute(cwd, dep)) if dep else None}
    require(bool(result), "no compile inputs for admitted shared target")
    return result


def link_request(text, cwd, target):
    lines = [line for line in text.splitlines() if line.strip()]
    require(len(lines) == 1, "expected one CMake link command")
    argv = shlex.split(lines[0])
    require(argv and not any(token in {">", "<", "&&", "||", ";", "|"} for token in argv),
            "shell constructs in link command")
    require("-shared" in argv and absolute(cwd, argument(argv, "-o")) == target,
            "wrong shared link output")
    return {"scope": "DRIVER_ARGV_ONLY", "argv": argv, "target": str(target),
            "lld_provenance": "REQUIRES_ACTUAL_LLD_RECEIPT"}
