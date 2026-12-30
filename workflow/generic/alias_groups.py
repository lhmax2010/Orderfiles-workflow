"""Proof that every spelling of a ranked alias event selects one input section."""

from collections import defaultdict

from comdat import groups
from identity import ELF, owned_functions, parse_map, source_prefix_matches
from provenance import digest, need, sha

ALIAS = "PROVEN_ALIAS_GROUP"
TOKEN_PREFIX = "@alias-v1:"


def token(members):
    return TOKEN_PREFIX + digest(sorted(members))


def indexes(record, names, owned=None, *, linkage=None):
    """Keep actual final and object section indices, including duplicate definitions."""
    final, inputs = defaultdict(set), defaultdict(set)
    elf = ELF(record["elf"])
    try:
        for sym in elf.symbols(wanted=names) or []:
            if sym.section > 0:
                final[sym.name].add((sym.section, elf.code_address(sym), sym.size, sym.value & 1, sym.type))
    finally:
        elf.data.close()
    for label, obj in record["objects"].items():
        elf = ELF(obj["path"])
        try:
            members = {index: signature for signature, indices in groups(elf) for index in indices}
            for sym in elf.symbols(wanted=names) or []:
                if sym.section > 0:
                    if linkage is not None:
                        linkage[sym.name].add((label, sym.section, sym.binding, members.get(sym.section)))
                        if sym.section >= len(elf.sections):
                            continue
                    sec = elf.sections[sym.section]
                    inputs[sym.name].add((label, sym.section, sec.name, elf.code_address(sym), sym.size,
                                          sym.value & 1, sym.type, sec.size, members.get(sym.section)))
        finally:
            elf.data.close()
    return final, inputs, owned if owned is not None else owned_functions(record, names)[1], tuple(
        parse_map(record["map"].read_text()).values())


def entity(record, evidence, members):
    final, inputs, ownership, maps = evidence
    ordered = sorted(members)
    names = [member.rsplit(";", 1)[-1] for member in ordered]
    need(len(names) >= 2 and len(names) == len(set(names)), "alias group must contain distinct spellings")
    sites, definitions, rows = set(), set(), set()
    for member, name in zip(ordered, names, strict=True):
        prefix, _, _ = member.rpartition(";")
        need(not name.startswith("#") and not any(char.isspace() for char in name), "unrepresentable alias name")
        need(len(final[name]) == len(inputs[name]) == len(ownership[name]) == 1,
             f"alias name has missing or competing input/ELF ownership: {name}")
        site, = final[name]
        definition, = inputs[name]
        owner, = ownership[name]
        out_index, address, size, thumb, final_type = site
        label, section_index, section, offset, length, state, typ, section_size, signature = definition
        cwd, source, tu, map_label, output, start, span, input_label = owner
        need(typ == final_type == 2 and size == length == span == section_size > 0 and offset == 0
             and state == thumb and address == start and label == map_label and input_label == f"{label}:({section})",
             "alias is not a whole independently bound function section")
        need(not prefix or source_prefix_matches(record, cwd, source, prefix), "alias TU namespace differs")
        candidates = [row for row in maps if row.input == input_label and row.output == output
                      and row.address == address and row.size == size and any(
                          sym == name and pos in (address, address | thumb) for sym, pos, _ in row.symbols)]
        need(len(candidates) == 1, "alias lacks exactly one live Map input row")
        sites.add(site)
        definitions.add(definition)
        rows.add((candidates[0].row, input_label, output, tu))
    need(len(sites) == len(definitions) == len(rows) == 1, "aliases occupy different physical sections or ranges")
    out_index, address, size, thumb, _ = next(iter(sites))
    label, section_index, _, _, _, _, _, _, signature = next(iter(definitions))
    map_row, input_label, output, tu = next(iter(rows))
    return {"address": address, "size": size, "thumb": bool(thumb), "elf_section_index": out_index,
            "input_section_index": section_index, "input": input_label, "map_row": map_row, "output": output,
            "object_sha256": record["objects"][label]["sha256"], "comdat_signature": signature,
            "logical_tu": tu[0], "source_sha256": tu[1], "build_id": record["build_id"]}


def bind_groups(training, release, declarations):
    if not declarations:
        return {}
    names = {full.rsplit(";", 1)[-1] for members in declarations.values() for full in members}
    train, target = indexes(training, names), indexes(release, names)
    result = {}
    for key, members in declarations.items():
        need(key == token(members), "alias declaration token differs")
        try:
            a, b = entity(training, train, members), entity(release, target, members)
            need((a["logical_tu"], a["source_sha256"]) == (b["logical_tu"], b["source_sha256"]),
                 "alias group changed source TU")
        except ValueError as error:
            result[key] = {"error": str(error), "members": sorted(members)}
        else:
            result[key] = {"verdict": ALIAS, "logical_tu": a["logical_tu"], "members": sorted(members),
                           "symbols": sorted(full.rsplit(";", 1)[-1] for full in members),
                           "training": a, "release": b}
    return result


def release_groups(proofs):
    return {tuple(row["symbols"]): row["release"]["input"] for row in proofs.values() if row.get("verdict") == ALIAS}


def placement_ranks(order, proofs, policy=None):
    """Expand representative ranks for inspection of the linked ELF and Map."""
    if policy is None or "ranked_alias_groups" not in policy:
        return order, release_groups(proofs)
    selected = policy["ranked_alias_groups"]
    need(len(order) == len(set(order)) and selected.keys() <= set(order)
         and len(selected) == len(set(selected.values())), "invalid alias representative ranks")
    excluded = [row["identity"] for row in policy["excluded"] if row["identity"].startswith(TOKEN_PREFIX)]
    groups = {key for key in proofs if key.startswith(TOKEN_PREFIX)}
    need(len(excluded) == len(set(excluded)) and set(excluded).isdisjoint(selected.values())
         and groups == set(excluded) | set(selected.values()) and len(groups) == policy["alias_groups"],
         "alias placement disposition differs from accounting")
    ranks, aliases = [], {}
    for name in order:
        if name not in selected:
            ranks.append(name)
            continue
        identity = selected[name]
        proof = proofs[identity]
        members = tuple(proof["symbols"])
        need(proof["verdict"] == ALIAS and identity == token(proof["members"])
             and members == tuple(sorted({s.rsplit(";", 1)[-1] for s in proof["members"]}))
             and len(members) >= 2 and name == members[0], "alias representative lacks exact identity proof")
        ranks.extend(members)
        aliases[members] = proof["release"]["input"]
    need(len(ranks) == len(set(ranks)), "linked alias name has multiple ranked identities")
    return ranks, aliases
