"""Validate the checked-in JSON Schema subset and cross-field invariants offline."""
from pathlib import Path, PurePosixPath
import re

from provenance import need, read

HERE = Path(__file__).resolve().parent


document = read


def check(value, rule, label):
    types = {"object": dict, "array": list, "integer": int, "string": str, "boolean": bool, "null": type(None)}
    need(type(value) is types[rule["type"]], f"{label}: wrong type")
    if "enum" in rule:
        need(value in rule["enum"], f"{label}: unsupported value")
    if isinstance(value, dict):
        properties = rule["properties"]
        additional = rule.get("additionalProperties")
        need(set(rule["required"]) <= value.keys() and (additional or value.keys() <= properties.keys()), f"{label}: missing or unknown keys")
        for key, item in value.items():
            check(item, properties.get(key, additional), f"{label}.{key}")
    elif isinstance(value, list):
        need(len(value) >= rule.get("minItems", 0), f"{label}: missing items")
        for i, item in enumerate(value):
            check(item, rule["items"], f"{label}[{i}]")
    elif isinstance(value, str):
        need(len(value) >= rule.get("minLength", 0) and "\x00" not in value
             and re.search(rule.get("pattern", ""), value), f"{label}: invalid string")
    elif type(value) is int:
        need(rule.get("minimum", value) <= value <= rule.get("maximum", value), f"{label}: out of range")


def relative(text):
    path = PurePosixPath(text)
    need(not path.is_absolute() and ".." not in path.parts and str(path) == text and text != ".",
         f"expected canonical relative path: {text}")
    return text


def load(path):
    data = document(path)
    check(data, document(HERE / "package.schema.json"), "profile")
    relative(data["spec"])
    names = set()
    for target in data["targets"]:
        name = target["soname"]
        if "install_path" in target:
            need(PurePosixPath(relative(target["install_path"])).name == name, "install path must bind SONAME")
        variants = [row["name"] for row in target["variants"]]
        need(name not in names and variants.count(target["installed_variant"]) == 1
             and len(variants) == len(set(variants)), "duplicate SONAME or unresolved installed variant")
        for row in target["variants"]:
            relative(row["output"])
        names.add(name)
    need(data.get("product_build_id_stock", {}).keys() <= names, "stock Build ID receipt names an unknown target")
    scenes = data["workloads"]
    need(scenes["TRAIN"]["argv"] != scenes["HELD_OUT"]["argv"] or
         scenes["TRAIN"]["inputs"] != scenes["HELD_OUT"]["inputs"], "HELD_OUT repeats TRAIN")
    for scene in scenes.values():
        need((scene["stdout_sha256"] == "baseline") == (scene["oracle"] == "baseline-stdout"),
             "oracle mode and expected digest disagree")
        keys = [v["name"] for v in scene.get("environment", [])]
        need(len(keys) == len(set(keys)) and all(not k.startswith(("LD_", "LLVM_", "ORDERFILE_", "QEMU_"))
             and k not in ("PATH", "HOME") for k in keys), "reserved or duplicate workload environment")
        for item in scene["inputs"]:
            relative(item["path"])
    return data


def match_target(targets, output):
    matched = [(t["soname"], v["name"], v["name"] == t["installed_variant"])
               for t in targets for v in t["variants"] if PurePosixPath("/" + output.lstrip("/")).match("/" + v["output"])]
    need(len(matched) <= 1, "overlapping link output rules")
    return matched[0] if matched else (None, None, False)
