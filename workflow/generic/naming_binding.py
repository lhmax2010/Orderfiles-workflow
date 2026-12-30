"""Bind an approved local naming deviation to the exact generation inputs."""
from collections import defaultdict
from pathlib import Path
import re
import subprocess

from identity import ELF, build, linked_definitions, owned_functions, parse_map
from provenance import artifact, descriptor, need, read, sha
from release_validator import archive_inputs

FLAG = "UNIQUE_INTERNAL_LINKAGE_NAMES"


def verify_binding(root, ref, name, side):
    from unique_linkage import compare, distinct_suffixes

    receipt = artifact(root, ref)
    row = read(receipt)
    need(row["status"] == "PASS" and row["deviation"] == FLAG and name in row["targets"],
         "unadmitted naming deviation")
    native = row["native"]
    target = native.get(name, {}).get("after", {})
    for key in ("elf", "map", "closure"):
        observed = side.get("native_map", side.get("map")) if key == "map" else side.get(key)
        need(observed is not None and key in target
             and sha(artifact(root, observed)) == sha(artifact(receipt.parent, target[key])),
             f"naming proof differs from actual target {key}")
    need(set(native) == set(row["targets"]) and all(
        isinstance(binding.get(phase), dict) and binding[phase].get("inputs")
        for binding in native.values() for phase in ("before", "after")
    ), "naming proof must include both native sides and their linked inputs")
    scoped = {unit for binding in native.values() for unit in binding["after"]["inputs"]}
    records = row.get("objects", [])
    named = {entry["tu"]: entry for entry in records}
    need(named and len(named) == len(records) and named.keys() == scoped,
         "naming proof object inventory is absent or differs from its native scope")

    objects = {entry["map_label"]: sha(artifact(root, entry["object"])) for entry in side["objects"]}
    expected = {entry["map_label"]: entry["sha256"] for entry in native[name]["after"]["inputs"].values()}
    need(objects and len(objects) == len(side["objects"]) == len(expected) and objects == expected,
         "naming proof differs from actual linked objects")

    changed, validated = set(), set()
    for binding in native.values():
        before, after = binding["before"], binding["after"]
        need(before["inputs"].keys() == after["inputs"].keys(), "naming proof TU scopes differ")
        closures = []
        for phase, proof in (("before", before), ("after", after)):
            linked = ELF(artifact(receipt.parent, proof["elf"]))
            try:
                need(linked.type == 3, "naming proof requires native ET_DYN")
            finally:
                linked.data.close()
            mapping = parse_map(artifact(receipt.parent, proof["map"]).read_text())
            labels = {record.input.split(":(", 1)[0] for record in mapping.values()}
            _, args, captured = archive_inputs(artifact(receipt.parent, proof["closure"]))
            closures.append((args, captured))
            for tu, details in proof["inputs"].items():
                member = artifact(receipt.parent, named[tu][phase])
                need(details["sha256"] == sha(member) == captured.get(tu.lstrip("/"))
                     and details["map_label"] in labels, "naming proof TU differs from native Map or closure")
        (old_args, old), (new_args, new) = closures
        scope = {"/" + path for path in old.keys() & new.keys() if old[path] != new[path]}
        need(old_args == new_args and old.keys() == new.keys()
             and scope == set(binding.get("closure_changes", [])) <= before["inputs"].keys(),
             "naming proof closure differences are not bound to selected TUs")
        changed.update(scope)
        for tu in before["inputs"].keys() - validated:
            item = named[tu]
            observed = compare(*(artifact(receipt.parent, item[key]) for key in ("before", "after")))
            need(all(item.get(key) == value for key, value in observed.items()),
                 "naming proof rename inventory differs from actual symbols")
            validated.add(tu)
    need(set(row.get("changed_objects", [])) == changed, "naming proof changed object inventory differs")
    distinct_suffixes(records)
    return receipt

SUFFIX = re.compile(r"(.+)\.__uniq\.([0-9]+)")


def requires_proof(root, side):
    image = ELF(artifact(root, side["elf"]))
    try:
        return any(SUFFIX.fullmatch(sym.name) for sym in image.symbols() or ())
    finally:
        image.data.close()


def exact_spelling(root, side, ref, name, folder, architecture):
    proof = read(verify_binding(root, ref, name, side))
    paths = proof["native"][name]["after"]["inputs"]
    names = {symbol for item in proof["objects"] if item["tu"] in paths for symbol in item["renamed"].values()}
    need(all(SUFFIX.fullmatch(symbol) for symbol in names), "unproved unique linkage spelling")
    if not names:
        return side
    before = artifact(root, side["map"])
    rows = before.read_text().splitlines(keepends=True)
    parsed = parse_map("".join(rows))
    image = build(root, side, architecture)
    definitions, owners = owned_functions(image, names)
    maps = defaultdict(list)
    for record in parsed.values():
        maps[record.output, record.input].append(record)
    bases = sorted({SUFFIX.fullmatch(symbol)[1] for symbol in names})
    tool = Path("/usr/bin/c++filt")
    output = subprocess.run([tool], input="\n".join(bases)+"\n", text=True, capture_output=True, check=True)
    spellings = dict(zip(bases, output.stdout.splitlines(), strict=True))
    for symbol in sorted(names):
        if not definitions[symbol]:
            continue
        base, suffix = SUFFIX.fullmatch(symbol).groups()
        need(len(owners[symbol]) == 1, "renamed symbol lacks unique linked ET_REL ownership")
        owner, = owners[symbol]
        section, address, size, label = owner[4:8]
        need(linked_definitions(image, symbol, local_only=True) == [(section, address, size, 0)]
             and label.endswith(f":(.text.{symbol})"), "renamed symbol has no exact local input section")
        matches = [row for row in maps[section, label] if (row.address, row.size) == (address, size)]
        need(len(matches) == 1, "renamed FUNC has no exact Map input")
        record, = matches
        choices = [(spelling, value, line) for spelling, value, line in record.symbols
                   if value in (address, address | 1) and spelling in {symbol, f"{spellings[base]} (.__uniq.{suffix})"}]
        need(len(choices) == 1, "renamed FUNC has no unique Map spelling witness")
        spelling, value, line = choices[0]
        if spelling != symbol:
            rows[line-1] = rows[line-1].replace(spelling, symbol, 1)
            record.symbols = [(symbol, value, line) if entry[2] == line else entry for entry in record.symbols]
    text = "".join(rows)
    need(parse_map(text) == parsed, "naming projection changed other Map facts")
    folder.mkdir()
    mapped = folder/before.name
    mapped.write_text(text)
    return {**side, "native_map": side.get("native_map", side["map"]), "map": descriptor(mapped)}
