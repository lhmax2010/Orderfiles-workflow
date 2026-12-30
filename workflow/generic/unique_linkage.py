"""Byte and relocation proof for the target-local Clang naming deviation."""
from collections import Counter, defaultdict
from hashlib import sha256
import re

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

from pathlib import Path
from tempfile import TemporaryDirectory

from native_link import take_option
from identity import build
from provenance import artifact, descriptor, digest, need, sha
from release_validator import archive_inputs
from replay import unpack

FLAG = "-funique-internal-linkage-names"
DEVIATION = "UNIQUE_INTERNAL_LINKAGE_NAMES"
SUFFIX = re.compile(r"(.+)\.__uniq\.([0-9]+)")


def allocated(elf):
    sections = [(index, section) for index, section in enumerate(elf.iter_sections()) if section["sh_flags"] & 2]
    return {index: (ordinal, section) for ordinal, (index, section) in enumerate(sections)}


def section_id(index, coordinates):
    need(index == 0 or index in coordinates, "allocated section refers to a non-allocated section")
    return None if index == 0 else coordinates[index][0]


def snapshot(elf):
    need(elf.header["e_type"] == "ET_REL", "expected an ET_REL object")
    coordinates = allocated(elf)
    sections = []
    for _, section in coordinates.values():
        header = section.header
        sections.append((header.sh_type, header.sh_flags, header.sh_addr, header.sh_size,
                         header.sh_addralign, header.sh_entsize,
                         section_id(header.sh_link, coordinates),
                         section_id(header.sh_info, coordinates) if header.sh_flags & 0x40 else header.sh_info,
                         None if header.sh_type == "SHT_NOBITS" else sha256(section.data()).hexdigest()))
    relocations = []
    for rel in elf.iter_sections():
        if not isinstance(rel, RelocationSection) or rel["sh_info"] not in coordinates:
            continue
        symtab = elf.get_section(rel["sh_link"])
        need(isinstance(symtab, SymbolTableSection), "relocations lack a symbol table")
        source = coordinates[rel["sh_info"]][0]
        for row in rel.iter_relocations():
            sym = symtab.get_symbol(row["r_info_sym"])
            index = sym["st_shndx"]
            binding = sym["st_info"]["bind"]
            if isinstance(index, int):
                need(index in coordinates, "allocated relocation targets a non-allocated section")
                target = ("section", coordinates[index][0])
            else:
                target = ("special", index)
            # External and preemptible references still link by name. Internal
            # references are pinned to their input section and symbol offset.
            symbol = (target, sym["st_value"], sym["st_size"], sym["st_info"]["type"], binding,
                      tuple(sorted(sym["st_other"].items())), sym.name if binding != "STB_LOCAL" else "")
            relocations.append((source, row["r_offset"], row["r_info_type"],
                                row["r_addend"] if rel.is_RELA() else None, symbol))
    return (elf.elfclass, elf.little_endian, elf.header["e_machine"], elf.header["e_flags"],
            sections, Counter(relocations))


def local_functions(elf):
    coordinates = allocated(elf)
    symtab = elf.get_section_by_name(".symtab")
    need(isinstance(symtab, SymbolTableSection), "ET_REL has no static symbol table")
    found = {}
    for symbol in symtab.iter_symbols():
        if symbol["st_info"]["bind"] != "STB_LOCAL" or symbol["st_info"]["type"] != "STT_FUNC":
            continue
        index = symbol["st_shndx"]
        need(index in coordinates and coordinates[index][1]["sh_flags"] & 4, "local FUNC has no executable section")
        ordinal, section = coordinates[index]
        offset = symbol["st_value"] & ~1 if elf.header["e_machine"] == "EM_ARM" else symbol["st_value"]
        need(0 <= offset < section["sh_size"] and offset + symbol["st_size"] <= section["sh_size"],
             "local FUNC falls outside its ET_REL section")
        need(symbol.name and symbol.name not in found, "local FUNC spelling is not unique inside its TU")
        found[symbol.name] = (ordinal, symbol["st_value"], symbol["st_size"],
                              tuple(sorted(symbol["st_other"].items())))
    return found


def externally_linked(elf):
    coordinates = allocated(elf)
    symtab = elf.get_section_by_name(".symtab")
    need(isinstance(symtab, SymbolTableSection), "ET_REL has no static symbol table")
    return Counter((sym.name, sym["st_value"], sym["st_size"], sym["st_info"]["bind"], sym["st_info"]["type"],
                    tuple(sorted(sym["st_other"].items())),
                    section_id(sym["st_shndx"], coordinates) if isinstance(sym["st_shndx"], int) else sym["st_shndx"])
                   for sym in symtab.iter_symbols() if sym["st_info"]["bind"] != "STB_LOCAL")


def unprototyped(elf, names):
    """Use the compiler's concrete C subprogram DIE, including an abstract origin."""
    found = defaultdict(list)
    need(elf.has_dwarf_info(), "unrenamed local FUNC has no DWARF prototype evidence")
    for cu in elf.get_dwarf_info().iter_CUs():
        for entry in cu.iter_DIEs():
            if entry.tag != "DW_TAG_subprogram" or not ({"DW_AT_low_pc", "DW_AT_ranges"} & entry.attributes.keys()):
                continue
            chain = [entry]
            while any(key in chain[-1].attributes for key in ("DW_AT_abstract_origin", "DW_AT_specification")):
                key = next(key for key in ("DW_AT_abstract_origin", "DW_AT_specification")
                           if key in chain[-1].attributes)
                die = chain[-1].get_DIE_from_attribute(key)
                need(die is not None and die not in chain, "unresolved C prototype origin")
                chain.append(die)
            attrs = {key: value.value for die in reversed(chain) for key, value in die.attributes.items()}
            raw = attrs.get("DW_AT_linkage_name", attrs.get("DW_AT_name", b""))
            name = raw.decode() if isinstance(raw, bytes) else raw
            if name in names:
                found[name].append(not attrs.get("DW_AT_prototyped", False))
    return {name for name, facts in found.items() if facts == [True]}


def c_spelling(mangled):
    prefix = re.match(r"_ZL([1-9][0-9]*)", mangled)
    return mangled[prefix.end():prefix.end() + int(prefix[1])] if prefix else mangled


def compare(before, after):
    with before.open("rb") as source, after.open("rb") as candidate:
        old, new = ELFFile(source), ELFFile(candidate)
        a, b = snapshot(old), snapshot(new)
        need(a[:4] == b[:4], "ET_REL target or flags changed")
        need(a[4] == b[4], "allocated code/data bytes or section layout changed")
        need(a[5] == b[5], "allocated relocation locations, types, addends or targets changed")
        need(externally_linked(old) == externally_linked(new), "externally linked ET_REL symbol changed")
        original, actual = local_functions(old), local_functions(new)
        same = set(original) & set(actual)
        need(not any(".__uniq." in name for name in original), "baseline already contains unique local names")
        exceptional = unprototyped(old, same) if same else set()
        need(same == exceptional, "a local FUNC with a C prototype is missing the unique suffix")
        renamed = {}
        patterns = set()
        by_location = defaultdict(set)
        for name, site in original.items():
            by_location[site].add(name)
        for name in actual.keys() - same:
            match = SUFFIX.fullmatch(name)
            need(match is not None, "missing unique suffix")
            source = by_location[actual[name]] & {match[1], c_spelling(match[1])}
            need(len(source) == 1, "renamed local FUNC lacks an exact original ET_REL location and spelling")
            original_name, = source
            need(original_name not in renamed, "repeated unique suffix mapping")
            renamed[original_name] = name
            patterns.add(match[2])
        need(len(patterns) <= 1 and set(renamed) | same == original.keys(), "TU has inconsistent unique names")
        need(all(actual[renamed.get(name, name)] == site for name, site in original.items()),
             "local FUNC changed its ET_REL position, size or attributes")
        return {"suffix": next(iter(patterns), None), "renamed": dict(sorted(renamed.items())),
                "unprototyped": sorted(exceptional), "sections": len(a[4]), "relocations": sum(a[5].values()),
                "allocated_sha256": digest(a[4]), "relocations_sha256": digest(sorted(map(repr, a[5].items())))}


def distinct_suffixes(rows):
    used = defaultdict(set)
    for row in rows:
        if row["suffix"] is not None:
            used[row["suffix"]].add(row["tu"])
    need(all(len(tus) == 1 for tus in used.values()), "unique suffix repeats across different TUs")


def unchanged_libraries(before, after, targets):
    need(before.keys() == after.keys(), "Release target library inventory changed")
    for name in before.keys() - set(targets):
        need(before[name].read_bytes() == after[name].read_bytes(), f"other Release ELF changed: {name}")


def scoped_objects(links, targets):
    selected = set(targets)
    need(selected and selected <= links.keys(), "invalid unique-linkage target selection")
    scope = set().union(*(set(links[name]) for name in selected))
    other = set().union(*(set(links[name]) for name in links.keys() - selected))
    need(scope and not scope.intersection(other), "selected object is also linked by an unselected library")
    return scope


def native_scope(root, side, linked, records, scope, architecture):
    native = build(root, side, architecture)
    need(native["elf"] == linked or sha(native["elf"]) == sha(linked), "selected ELF differs from native link")
    with TemporaryDirectory(prefix="unique-linkage-") as tmp:
        unpack(artifact(root, side["closure"]), Path(tmp)/"capture", native)
    grouped = defaultdict(list)
    for label, obj in native["objects"].items():
        grouped[obj["sha256"]].append(label)
    claimed = {path: records[path]["object"]["sha256"] for path in scope}
    need(len(set(claimed.values())) == len(claimed) and set(claimed.values()) == grouped.keys()
         and all(len(labels) == 1 for labels in grouped.values()),
         "compile records do not bind one-to-one to the selected Map and native closure")
    return {"inputs": {path: {"sha256": value, "map_label": grouped[value][0]} for path, value in claimed.items()},
            **{key: descriptor(artifact(root, side[key])) for key in ("elf", "map", "closure")}}


def prove_deviation(root, old, new, before_links, after_links, targets, before, after, *,
                    before_native=None, after_native=None, architecture="armv7l"):
    need(before_native is not None and after_native is not None and set(targets) <= before_native.keys()
         and set(targets) <= after_native.keys(), "selected native ELF, Map and closure evidence is required")
    changed = verify_compile_scope(old, new, before_links, after_links, targets)
    bindings = {}
    for name in sorted(targets):
        scopes = []
        for sides, linked, records, links in ((before_native, before, old, before_links),
                                               (after_native, after, new, after_links)):
            scopes.append(native_scope(root, sides[name], linked[name], records, links[name], architecture))
        bindings[name] = {"before": scopes[0], "after": scopes[1],
                          "closure_changes": closure_scope(before_native[name], after_native[name],
                                                           changed & set(before_links[name]), root=root)}
    rows = []
    for name in sorted(scoped_objects(before_links, targets)):
        source, candidate = (artifact(root, record[name]["object"]) for record in (old, new))
        rows.append({"tu": name, "before": descriptor(source), "after": descriptor(candidate),
                     **compare(source, candidate)})
    distinct_suffixes(rows)
    unchanged_libraries(before, after, targets)
    return {"status": "PASS", "deviation": DEVIATION, "targets": sorted(targets),
            "changed_objects": sorted(changed), "objects": rows, "native": bindings}

def verify_compile_scope(old, new, before_links, after_links, targets):
    """Bind the flag to selected library objects, rejecting shared TUs."""
    scope = scoped_objects(before_links, targets)
    need(scope == scoped_objects(after_links, targets), "selected target object scope changed")
    old_linked, new_linked = (set().union(*map(set, links.values())) for links in (before_links, after_links))
    need(old_linked == new_linked and scope <= old_linked <= old.keys() and new_linked <= new.keys(),
         "linked compiler object inventory changed")
    need(all(row["argv"].count(FLAG) == int(name in scope) for name, row in new.items()),
         "unique linkage flag was omitted or reached another compiler invocation")
    changed = set()
    for name in sorted(old_linked):
        base, candidate = old[name], new[name]
        _, a = take_option(base["argv"], "-MF")
        _, b = take_option(candidate["argv"], "-MF")
        need(FLAG not in a and a == [arg for arg in b if arg != FLAG]
             and base["cwd"] == candidate["cwd"] and base["compiler"] == candidate["compiler"]
             and base["instrumented"] == candidate["instrumented"], f"compilation scope or argv changed: {name}")
        if base["object"]["sha256"] != candidate["object"]["sha256"]:
            changed.add(name)
    need(changed <= scope, "non-target ET_REL bytes changed")
    return changed


def closure_scope(before, after, allowed, *, root=Path(".")):
    _, a, old = archive_inputs(artifact(root, before["closure"]))
    _, b, new = archive_inputs(artifact(root, after["closure"]))
    need(a == b and old.keys() == new.keys(), "unordered link argv or closure membership changed")
    changed = {"/" + key for key in old if old[key] != new[key]}
    need(changed <= allowed, "closure changed outside the proved object files: " + ", ".join(sorted(changed - allowed)))
    return sorted(changed)
