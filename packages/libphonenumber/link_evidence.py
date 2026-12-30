"""Report C++ COMDAT placement using the actual GBS Map, ELF, and input objects."""
from collections import defaultdict
from pathlib import Path

from comdat import groups
from identity import ELF, build, owned_functions, parse_map
from provenance import need, sha


def report(side, guest_cwd, flags, archive):
    bound = build(Path("/"), side)
    present = {row.input for row in parse_map(bound["map"].read_text()).values()}
    by_signature = defaultdict(dict)
    symbol_names = set()
    group_count = 0
    for label, obj in bound["objects"].items():
        joined = Path(label) if Path(label).is_absolute() else guest_cwd / label
        recorded_path = joined.as_posix().lstrip("/")
        need(archive.get(recorded_path) == obj["sha256"], f"Map object differs from reproduce archive: {label}")
        elf = ELF(obj["path"])
        try:
            functions = defaultdict(set)
            for sym in elf.symbols() or ():
                if sym.type == 2 and sym.size:
                    functions[sym.section].add(sym.name)
            for signature, sections in groups(elf):
                group_count += 1
                code = [i for i in sections if elf.sections[i].flags & 4]
                if not code:
                    continue
                names = set().union(*(functions[i] for i in code))
                need(label not in by_signature[signature], "reused COMDAT signature in the same ET_REL")
                by_signature[signature][label] = {
                    "input_sections": [f"{label}:({elf.sections[i].name})" for i in code],
                    "functions": names, "tu": obj["tu"][2][0]}
        finally:
            elf.data.close()
    repeated = {signature: members for signature, members in by_signature.items() if len(members) > 1}
    for members in repeated.values():
        for member in members.values():
            symbol_names.update(member["functions"])
    _, exact = owned_functions(bound, symbol_names)
    discarded, winners, rows = 0, 0, []
    for name, members in sorted(repeated.items()):
        placement = {}
        for label, member in members.items():
            placement[label] = sorted({(symbol, address, section)
                for symbol in member["functions"]
                for _, _, _, source, _, address, _, section in exact[symbol]
                if source == label and section in member["input_sections"]})
        prevailing = [label for label, positions in placement.items() if positions]
        if len(prevailing) == 1:
            winners += 1
        for label, member in sorted(members.items()):
            live = sorted(set(member["input_sections"]) & present)
            disposition = "UNRESOLVED"
            if len(prevailing) == 1:
                if label == prevailing[0]:
                    disposition = "PREVAILING_MAP_ELF_OBJECT_TU"
                elif not live:
                    disposition = "DUPLICATE_COMDAT_NO_LIVE_CODE_WITH_PROVEN_WINNER"
                    discarded += 1
            rows.append({"signature": name, "object": label, "tu": member["tu"], "disposition": disposition,
                         "placed_functions": placement[label], "live_group_code": live})
    relevant = [value for value in flags if value in ("--gc-sections", "--no-gc-sections") or
                value.startswith(("--icf=", "-icf="))]
    return {"scope": "DIRECT_COMDAT_CODE_GROUPS_FROM_ACTUAL_GBS",
            "elf_sha256": sha(bound["elf"]), "map_sha256": sha(bound["map"]),
            "actual_gc_icf_flags": relevant, "gc_discarded": "REQUIRES_POSITIVE_GC_DIAGNOSTIC",
            "comdat_groups": group_count, "cross_object_code_signatures": len(repeated),
            "groups_with_exact_winner": winners, "non_live_duplicate_objects": discarded, "objects": rows}
