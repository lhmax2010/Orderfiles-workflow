"""Exact ARM ELF32/ET_REL/LLD Map identity and checked translation units."""
from collections import Counter, defaultdict
from pathlib import Path
import posixpath
import shlex
import sys

from provenance import artifact, artifact_path, need, read
from native_link import take_option

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"vendor/validator"))
from elf import ELF
from layout import combine_ranges, parse_map
from comdat import grouped_functions, prevailing_input


def image(path, kind, architecture="armv7l"):
    elf = ELF(path)
    try:
        need(elf.endian == "<" and elf.type == kind, "wrong ELF endianness or type")
        if architecture == "aarch64":
            need(elf.machine == 183 and elf.is_64, "expected little-endian AArch64 ELF64")
        else:
            need(architecture == "armv7l" and elf.machine == 40 and not elf.is_64,
                 f"expected little-endian ARM ELF32 type {kind}: {path.name}")
            flags, = elf.unpack("I", 36)
            need(flags & 0xff000000 == 0x05000000 and not flags & 0x400,
                 f"expected ARM EABI5 without hard-float ABI: {path.name}")
        need(kind != 3 or not any(section.name == ".interp" for section in elf.sections), "ELF DSO must have no program interpreter")
        return elf.build_id, {s.name: (s.address, s.size) for s in elf.sections if s.flags & 4 and s.size}
    finally:
        elf.data.close()


def function_rows(elf, names, *, include_unsized=False):
    values = defaultdict(set)
    for symbol in elf.symbols(wanted=names) or []:
        if ((symbol.type == 2 or include_unsized and symbol.type == 0)
                and (symbol.size or include_unsized) and 0 < symbol.section < len(elf.sections)
                and elf.sections[symbol.section].flags & 4):
            sec = elf.sections[symbol.section]
            start = elf.code_address(symbol)
            if sec.address <= start < sec.address + sec.size and start + symbol.size <= sec.address + sec.size:
                values[symbol.name].add((sec.name, start, symbol.size))
    return values


def functions(path, names, *, include_unsized=False):
    elf = ELF(path)
    try:
        return function_rows(elf, names, include_unsized=include_unsized)
    finally:
        elf.data.close()


def checked_tu(root, obj, data):
    cwd = artifact_path(root/data["cwd"]).resolve(strict=True)
    src = artifact(root, data["source"]).resolve()
    dep = artifact(root, data["depfile"])
    # The first Make rule is the compiler's own object-to-main-source prerequisite.
    rule = dep.read_text().replace("\\\n", " ").splitlines()[0]
    targets, sep, prerequisites = rule.partition(":")
    lhs, rhs = shlex.split(targets), shlex.split(prerequisites)
    need(sep and len(lhs) == 1 and rhs and cwd.is_dir() and
         artifact_path(cwd/lhs[0]).resolve() == obj.resolve() and artifact_path(cwd/rhs[0]).resolve() == src,
         f"TU dependency evidence differs for {obj.name}")
    need(isinstance(data["id"], str) and data["id"] and not Path(data["id"]).is_absolute(),
         "missing or absolute logical TU ID")
    return cwd, src, (data["id"], data["source"]["sha256"])


def source_prefix_matches(image_data, cwd, source, prefix):
    if not Path(prefix).is_absolute():
        return (cwd/prefix).resolve() == source
    guest = image_data.get("build_roots", {}).get(cwd)
    if guest is None:
        return artifact_path(prefix).resolve() == source
    tree = image_data.get("source_roots", {}).get(cwd, guest)
    return project_build_path(cwd, guest, tree, prefix) == source


def project_build_path(cwd, guest, tree, value):
    """Map a guest path inside a declared source tree, including sibling Meson sources."""
    recorded = Path(posixpath.normpath(guest/value))
    if recorded.is_relative_to(tree):
        local_tree = cwd if guest == tree else cwd.parents[len(guest.relative_to(tree).parts) - 1]
        return (local_tree/recorded.relative_to(tree)).resolve()
    return None


def cmake_depfile_target(root, tu, obj, checksum, target, cwd, guest, tree):
    """Verify the exceptional CMake -MT base independently of its compiler cwd."""
    proof = tu["cmake_depfile_target"]
    parent = Path(proof["base"])
    label = Path(target)
    need(parent in guest.parents and parent.is_relative_to(tree) and not label.is_absolute()
         and ".." not in label.parts, "invalid CMake depfile target base")
    cache = artifact(root, proof["cache"])
    record_path = artifact(root, proof["compile_record"])
    original = artifact(root, tu["original_depfile"])
    need(cache == project_build_path(cwd, guest, tree, parent / "CMakeCache.txt")
         and f"CMAKE_CACHEFILE_DIR:INTERNAL={parent}" in cache.read_text().splitlines()
         and record_path == original.with_name("record.json"), "CMake depfile target evidence differs")
    record = read(record_path)
    mt, _ = take_option(record["argv"], "-MT")
    outputs, _ = take_option(record["argv"], "-o")
    expected = parent / label
    need(mt == [target] and len(outputs) == 1 and record["cwd"] == str(guest)
         and Path(posixpath.normpath(guest / outputs[0])) == expected
         and record["object"] == {"path": str(expected), "sha256": checksum}
         and record["depfile"]["sha256"] == tu["original_depfile"]["sha256"]
         and project_build_path(cwd, guest, tree, expected) == obj.resolve(),
         "CMake depfile -MT and compiler output bindings differ")
    return cache, record_path


def build(root, data, architecture="armv7l"):
    elf, link_map = (artifact(root, data[key]) for key in ("elf", "map"))
    bid, sections = image(elf, 3, architecture)
    need(bid and bid == data["build_id"], "ELF Build ID differs from manifest")
    objects, files, build_roots, source_roots = {}, {"elf": elf, "map": link_map}, {}, {}
    source_paths = defaultdict(set)
    for row in data["objects"]:
        label, path = row["map_label"], artifact(root, row["object"])
        image(path, 1, architecture)
        need(label and label not in objects, "duplicate or missing Map object label")
        i = len(objects)
        files.update({f"object:{i}": path, f"source:{i}": artifact(root, row["tu"]["source"]),
                      f"depfile:{i}": artifact(root, row["tu"]["depfile"])})
        tu = checked_tu(root, path, row["tu"])
        declared = row["tu"]
        if "original_depfile" in declared:
            original = artifact(root, declared["original_depfile"])
            files[f"original_depfile:{i}"] = original
            guest = Path(declared["build_cwd"])
            need(guest.is_absolute() and ".." not in guest.parts, "invalid recorded build cwd")
            tree = Path(declared.get("source_root", guest))
            need(tree.is_absolute() and ".." not in tree.parts and guest.is_relative_to(tree),
                 "invalid recorded source tree")
            cwd, src, _ = tu
            need(len(guest.relative_to(tree).parts) <= len(cwd.parents), "guest source tree exceeds the staged build tree")
            need(build_roots.setdefault(cwd, guest) == guest and source_roots.setdefault(cwd, tree) == tree,
                 "ambiguous guest build cwd or source tree")
            initial = original.read_text().replace("\\\n", " ").splitlines()[0]
            lhs, split, rhs = initial.partition(":")
            target, = shlex.split(lhs)
            primary, *_ = shlex.split(rhs)
            source_paths[cwd].add(posixpath.normpath(guest/primary))
            need(split and project_build_path(cwd, guest, tree, primary) == src,
                 "original GBS depfile differs from its projected source/object bindings")
            if "cmake_depfile_target" in declared:
                cache, record = cmake_depfile_target(root, declared, path, row["object"]["sha256"],
                                                     target, cwd, guest, tree)
                files.update({f"cmake_target_cache:{i}": cache, f"cmake_compile_record:{i}": record})
            else:
                need(project_build_path(cwd, guest, tree, target) == path.resolve(),
                     "original GBS depfile differs from its projected source/object bindings")
        objects[label] = {"path": path, "sha256": row["object"]["sha256"], "tu": tu}
    need(objects, "no ET_REL input objects")
    for cwd, sources in source_paths.items():
        need(posixpath.commonpath((build_roots[cwd], *sources)) == str(source_roots[cwd]),
             "source_root exceeds the recorded primary-source tree")
    return {"elf": elf, "map": link_map, "build_id": bid, "sections": sections, "objects": objects,
            "files": files, "build_roots": build_roots, "source_roots": source_roots}


def owned_rows(record):
    found, rows = set(), defaultdict(list)
    for row in parse_map(record["map"].read_text()).values():
        label, name = row.input.rsplit(":(", 1)
        if label not in record["objects"]:
            continue
        found.add(label)
        if row.output in record["sections"] and row.size:
            addr, size = record["sections"][row.output]
            need(addr <= row.address < row.address + row.size <= addr + size, "Map code range exceeds the ELF section")
            rows[label].append((name[:-1], row))
    need(found == record["objects"].keys() and rows, "Map does not contain the registered object labels")
    return rows


def owned_functions(record, names):
    final, verified = functions(record["elf"], names), defaultdict(set)
    for label, rows in owned_rows(record).items():
        obj = record["objects"][label]
        elf = ELF(obj["path"])
        try:
            existing = function_rows(elf, names)
            grouped = grouped_functions(elf, names) if any(section.kind == 17 for section in elf.sections) else {}
        finally:
            elf.data.close()
        for name, symbols in existing.items():
            for section, offset, size in symbols:
                for sec, row in rows:
                    end = row.address + offset
                    if section == sec and offset + size <= row.size and (row.output, end, size) in final[name]:
                        comdat = grouped.get((name, section, offset, size))
                        if comdat is not None and not prevailing_input(comdat, row, name, end):
                            continue
                        cwd, source, tu = obj["tu"]
                        verified[name].add((cwd, source, tu, label, row.output, end, size, row.input))
    return final, verified


def linked_definitions(record, name, *, local_only=False):
    """Keep every defined spelling, including binding and repeated symbol records."""
    elf = ELF(record["elf"])
    try:
        if local_only:
            need(not any(sym.section for sym in elf.symbols(dynamic=True, wanted={name}) or ()),
                 "all-copies rule requires ordinary local ELF definitions")
        definitions = []
        for sym in elf.symbols(wanted={name}) or ():
            if local_only and sym.section:
                need(0 < sym.section < len(elf.sections) and sym.binding == 0,
                     "all-copies rule requires ordinary local ELF definitions")
            if not 0 < sym.section < len(elf.sections):
                continue
            section = elf.sections[sym.section]
            address = elf.code_address(sym)
            need(sym.type == 2 and sym.size > 0 and section.flags & 4
                 and section.address <= address < address + sym.size <= section.address + section.size,
                 "same-named ELF definition is not a sized executable FUNC")
            definitions.append((section.name, address, sym.size, sym.binding))
        return definitions
    finally:
        elf.data.close()


def local_duplicate_sites(record, name, owners, positions, maps):
    """Bind every same-named Release definition to a distinct checked TU and Map input."""
    definitions = linked_definitions(record, name)
    need(len(definitions) >= 2, "Release has fewer than two same-named definitions")
    need(all(row[3] in (0, 1) for row in definitions) and sum(row[3] == 1 for row in definitions) <= 1,
         "Release duplicates require locals and at most one global FUNC")
    bindings = {row[:3]: row[3] for row in definitions}
    sites = set(bindings)
    need(len(sites) == len(definitions) == len(owners)
         and {(row[4], row[5], row[6]) for row in owners} == sites,
         "Release same-named definitions lack unique ET_REL/Map/TU ownership")
    need(len({row[2][0] for row in owners if row[2][0]}) == len(sites),
         "Release same-named definitions lack distinct TUs")
    result = []
    proven_positions = set()
    inputs = defaultdict(list)
    for row in maps:
        inputs[row.output, row.input].append(row)
    for _, _, tu, _, output, address, length, label in sorted(owners):
        mangled_section = name.startswith("_Z") and label.endswith(f":(.text.{name})")
        matches = [row for row in inputs[output, label]
                   if ((output, label, row.address, row.size) in positions
                       and row.address <= address < address + length <= row.address + row.size)
                   or (mangled_section and row.address == address and row.size == length)]
        need(len(matches) == 1, "Release duplicate lacks a unique named Map input")
        match, = matches
        proven_positions.add((output, label, match.address, match.size))
        result.append({"logical_tu": tu[0], "source_sha256": tu[1], "section": output,
                       "address": address, "size": length, "map_input": label,
                       "binding": ("LOCAL", "GLOBAL")[bindings[output, address, length]],
                       "map_row": match.row})
    need(len({row["map_input"] for row in result}) == len(sites),
         "Release same-named definitions share a Map input")
    need(set(positions) <= proven_positions, "Release duplicate has competing named Map positions")
    return result


def project(order, training, release, proofs=None, *, alias_groups=None):
    """Project only after the generator has ranked the complete training identities."""
    alias_groups = alias_groups or {}
    plain = {full.rsplit(";", 1)[-1] for full in order if full not in alias_groups}
    training_elf, train = owned_functions(training, plain)
    release_elf, base = owned_functions(release, plain)
    proofs = proofs or {}
    output, rows, counts = [], [], Counter()
    known, selected = set(), set()
    assigned, sites = set(), set()
    for full in order:
        if full in alias_groups:
            proof = alias_groups[full]
            verdict = proof.get("verdict", "UNPROVEN_ALIAS_GROUP")
            tu = proof.get("logical_tu", "UNKNOWN")
            if verdict == "PROVEN_ALIAS_GROUP":
                old, new = proof["training"], proof["release"]
                names = proof["symbols"]
                span = (old["address"], old["address"]+old["size"])
                site = (new["output"], new["address"])
                known.add(span)
                if site in sites or assigned.intersection(names):
                    verdict = "ALIAS_OR_SHARED_ADDRESS"
                else:
                    output.extend(names)
                    assigned.update(names)
                    sites.add(site)
                    selected.add(span)
            rows.append((full, full, verdict, tu))
            counts[verdict] += 1
            continue
        prefix, _, name = full.rpartition(";")
        t, r = train[name], base[name]
        status, tu = "INCLUDED", "UNKNOWN"
        if len(training_elf[name]) > 1 or len(release_elf[name]) > 1 or len(t) > 1 or len(r) > 1:
            status = "AMBIGUOUS_EXACT_SYMBOL"
        elif t and prefix:
            cwd, source, _, *_ = next(iter(t))
            if not source_prefix_matches(training, cwd, source, prefix):
                status = "IRPGO_NAMESPACE_MISMATCH"
        if status == "INCLUDED":
            if not training_elf[name]:
                status = "NO_TRAINING_OUTLINE"
            elif not release_elf[name]:
                status = "NO_RELEASE_OUTLINE"
            elif not t or not r:
                status = "NO_OBJECT_MAP_TU_PROOF"
            else:
                actual_tu, release_tu = next(iter(t))[2], next(iter(r))[2]
                tu = actual_tu[0]
                if actual_tu != release_tu:
                    status = "RELEASE_TU_MISMATCH"
                elif name.startswith("#") or any(char.isspace() for char in name):
                    status = "UNREPRESENTABLE_LLD_NAME"
                elif name in assigned:
                    status = "DUPLICATE_RELEASE_RANK"
                elif next(iter(r))[4:6] in sites:
                    status = "ALIAS_OR_SHARED_ADDRESS"
        proof = proofs.get(full)
        if proof and status in ("NO_TRAINING_OUTLINE", "NO_RELEASE_OUTLINE"):
            status, tu = proof["verdict"], proof["logical_tu"]
            if status == "TRAINING_INLINE_TO_RELEASE_OUTLINE_VERIFIED":
                if name in assigned or next(iter(r))[4:6] in sites:
                    status = "ALIAS_OR_SHARED_ADDRESS"
        included = status in ("INCLUDED", "TRAINING_INLINE_TO_RELEASE_OUTLINE_VERIFIED")
        if len(training_elf[name]) == 1:
            _, start, size = next(iter(training_elf[name]))
            span = (start, start+size)
            known.add(span)
            if included:
                selected.add(span)
        if included:
            output.append(name)
            assigned.add(name)
            sites.add(next(iter(r))[4:6])
        rows.append((full, name, status, tu))
        counts[status] += 1
    known_bytes = sum(b-a for a, b in combine_ranges(known))
    selected_bytes = sum(b-a for a, b in combine_ranges(selected))
    excluded = counts.get("RELEASE_INLINE_ONLY_VERIFIED", 0)
    sortable = len(order)-excluded
    selected_count = sum(counts[key] for key in ("INCLUDED", "TRAINING_INLINE_TO_RELEASE_OUTLINE_VERIFIED", "PROVEN_ALIAS_GROUP"))
    coverage = {"verified_inline_exclusions": excluded, "sortable_identity_count": sortable,
                "sortable_identity_coverage_pct": 100*selected_count/sortable if sortable else None,
                "observed_identities": len(order), "selected_identities": selected_count,
                "identity_match_pct": 100*selected_count/len(order),
                "known_training_union_bytes": known_bytes, "selected_training_union_bytes": selected_bytes,
                "known_training_byte_coverage_pct": 100*selected_bytes/known_bytes if known_bytes else None,
                "categories": dict(counts)}
    if alias_groups:
        coverage["release_symbol_lines"] = len(output)
    return output, rows, coverage
