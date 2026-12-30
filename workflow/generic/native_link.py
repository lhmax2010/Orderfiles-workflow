"""Native LLD evidence, shared by the launcher and the independent verifier."""
from pathlib import PurePosixPath
import re
import shlex

from provenance import need, sha

ORDER = "--symbol-ordering-file"
SAME_RUN_DSO = "SAME_RUN_DSO_INTERFACE_VERIFIED"


def driver_args(argv):
    result = []
    words = iter(argv)
    for word in words:
        if word.startswith("-Wl,"):
            result.extend(word[4:].split(","))
        elif word == "-Xlinker":
            arg = next(words, None)
            need(arg is not None, "missing -Xlinker argument")
            result.append(arg)
        else:
            result.append(word)
    return result


def take_option(args, key):
    """Return every operand and all remaining tokens in their original order."""
    rest, values = [], []
    words = iter(args)
    for word in words:
        if word == key or word.startswith(key + "="):
            value = next(words, "") if word == key else word[len(key) + 1:]
            need(value and not value.startswith("-"), f"missing operand for {key}")
            values.append(value)
        else:
            rest.append(word)
    return values, rest


def actual_order_scope(log, expected):
    """expected maps exact link output to its (Orderfile, Map) argument paths."""
    found = {}
    for number, line in enumerate(log.splitlines(), 1):
        if "symbol-ordering-file" not in line:
            continue
        command = re.sub(r"^(?:\[\s*\d+s\] )?(?:\[\d+/\d+\] )?(?:\+ )?", "", line)
        args = driver_args(shlex.split(command))
        orders, _ = take_option(args, ORDER)
        outputs, _ = take_option(args, "-o")
        maps, _ = take_option(args, "-Map")
        need(len(outputs) == 1 and outputs[0] in expected and outputs[0] not in found,
             "orderfile passed to an incorrect native link")
        order, map_path = expected[outputs[0]]
        need(orders == [order] and maps == [map_path], "native orderfile or Map path differs")
        found[outputs[0]] = number
    need(found.keys() == expected.keys(), "missing admitted native orderfile link")
    return found


def compare_native_closures(base, actual, order=None, *, same_run=None, verified=None):
    """Check exact input bytes and optionally bind changed DSOs to the current build."""
    from release_validator import archive_inputs

    _, before, inputs = archive_inputs(base)
    _, after, candidate = archive_inputs(actual)
    values, after = take_option(after, ORDER)
    need(not take_option(before, ORDER)[0], "Baseline already uses an orderfile")
    if order is not None:
        need(len(values) == 1, "expected exactly one orderfile")
        path = PurePosixPath(values[0])
        key = str(path).lstrip("/")
        need(".." not in path.parts and path.name == order.name and key not in inputs
             and candidate.pop(key, None) == sha(order), "captured orderfile differs from publication")
    else:
        need(not values, "unordered native link used orderfile")
    need(before == after and inputs.keys() == candidate.keys(), "Release closure differs from Baseline")
    changes = [key for key in sorted(inputs) if inputs[key] != candidate[key]]
    evidence = []
    for key in changes:
        need(same_run is not None, "Release closure differs from Baseline")
        name = PurePosixPath(key).name
        matches = [(target, a, b) for target, (a, b) in same_run.items()
                   if PurePosixPath(a["path"]).name == PurePosixPath(b["path"]).name == name
                   and (a["sha256"], b["sha256"]) == (inputs[key], candidate[key])]
        need(len(matches) == 1 and key in before, f"changed closure member is not a same-run target DSO: {key}")
        from dso_interface import require_same_interface
        from provenance import artifact

        target, a, b = matches[0]
        require_same_interface(artifact(base.parent, a), artifact(actual.parent, b), target)
        evidence.append({"classification": SAME_RUN_DSO, "member": key, "soname": target,
                         "baseline_sha256": inputs[key], "release_sha256": candidate[key]})
    if verified is not None:
        verified.extend(evidence)
    return len(inputs)


def require_no_icf(args):
    for index, word in enumerate(args):
        need(not word.startswith("@"), "unexpanded response in exclusion proof")
        if word.lstrip("-").partition("=")[0] == "icf":
            value = word.partition("=")[2] if "=" in word else next(iter(args[index + 1:index + 2]), "")
            need(value == "none", "ICF incompatible with exclusion policy")


def select_variant(installed, variants, selected):
    """variants maps build-variant name to the corresponding packaged ELF."""
    matches = [name for name, payload in variants.items() if sha(payload) == sha(installed)]
    need(selected and matches == [selected], "installed SONAME variant is ambiguous or differs")
    return selected


def build_id_args(args, *, stock_sha256=None):
    settings = [arg for arg in args if arg.startswith("--build-id") or arg == "--no-build-id"]
    if settings and settings[-1] not in ("--no-build-id", "--build-id=none"):
        return [], []
    need(isinstance(stock_sha256, str) and re.fullmatch(r"[a-f0-9]{64}", stock_sha256),
         "NO-GO: selected link needs an explicit stock ELF without Build ID")
    return ["--build-id=sha1"], ["PRODUCT_BUILD_ID_INJECTED"]
