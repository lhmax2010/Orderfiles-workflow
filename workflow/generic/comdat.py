"""Corroborate executable COMDAT ownership with exact ELF and Map evidence."""
from collections import defaultdict
from dataclasses import dataclass

from provenance import need

SHT_GROUP = 17
SHF_GROUP = 0x200
PREVAILING = "COMDAT_PREVAILING_UNIQUE"


@dataclass(frozen=True)
class GroupedFunction:
    signature: str
    section_index: int
    binding: int
    thumb: bool


def groups(elf):
    """Return COMDAT signatures and their member indices from the actual SHT_GROUP."""
    symtabs = {}
    result = []
    for section in elf.sections:
        if section.kind != SHT_GROUP:
            continue
        need(section.size >= 8 and not section.size % 4, "invalid ELF section group size")
        raw = elf.unpack("I" * (section.size // 4), section.offset)
        flags, *members = raw
        if flags != 1:  # GRP_COMDAT
            continue
        need(len(set(members)) == len(members) and
             all(0 < member < len(elf.sections) and elf.sections[member].flags & SHF_GROUP
                 for member in members), "invalid COMDAT section member")
        if section.link not in symtabs:
            symtabs[section.link] = elf.indexed_symbols(section.link)
        sym = symtabs[section.link].get(section.info)
        need(sym is not None and sym.name, "missing COMDAT signature symbol")
        result.append((sym.name, tuple(members)))
    return result


def grouped_functions(elf, names):
    memberships = {}
    for signature, members in groups(elf):
        for member in members:
            need(member not in memberships, "section belongs to multiple COMDAT groups")
            memberships[member] = signature
    result = defaultdict(set)
    if memberships:
        for sym in elf.symbols(wanted=names) or []:
            if sym.type != 2 or not sym.size or sym.section not in memberships:
                continue
            sec = elf.sections[sym.section]
            if sec.flags & 4:
                coord = (sym.name, sec.name, elf.code_address(sym), sym.size)
                result[coord].add(GroupedFunction(memberships[sym.section], sym.section, sym.binding,
                                                  elf.machine == 40 and bool(sym.value & 1)))
    return result


def prevailing_input(members, row, name, address):
    """A Map input extent alone cannot attribute a COMDAT symbol to its object."""
    if len(members) != 1:
        return False
    member, = members
    valid_addresses = {address, address | 1} if member.thumb else {address}
    return (sum(symbol == name and value in valid_addresses for symbol, value, _ in row.symbols) == 1)


def unique_side(definitions, symbols, owners, raw):
    """Bind every definition to one COMDAT signature and the live one to ELF."""
    need(definitions and all(binding != 0 and signature for _, _, binding, signature in definitions),
         "local or non-COMDAT definition")
    signatures = {entry[3] for entry in definitions}
    need(len(signatures) == 1, "COMDAT signatures differ")
    need(len(owners) == len(symbols) == 1, "live owner or final ELF definition is not unique")
    owner, = owners
    symbol, = symbols
    _, _, tu, label, output, address, size, input_label = owner
    need(symbol[1:3] == (address, size) and symbol[4] == 2 and output == ".text",
         "COMDAT owner differs from final ELF function")
    members = {entry for entry in raw if entry[0] == label and
               f"{entry[0]}:({entry[2]})" == input_label and entry[4:7] == (size, symbol[3], 2)}
    need(len(members) == 1 and all(any(row[:2] == d[:2] for d in definitions) for row in members),
         "COMDAT live owner has no unique bound object section")
    return {"signature": next(iter(signatures)), "definitions": sorted(definitions), "input": input_label,
            "output": output, "address": address, "size": size, "logical_tu": tu[0]}


def unique_pair(training, release):
    proof = {role: unique_side(*view) for role, view in (("training", training), ("release", release))}
    need(proof["training"]["signature"] == proof["release"]["signature"],
         "COMDAT signature changed between Training and Release")
    return proof
