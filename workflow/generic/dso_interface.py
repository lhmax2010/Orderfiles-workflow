"""Compare the linker-visible interface of two checked ET_DYN outputs."""
from collections import Counter

from provenance import need


def version_tables(elf, tags):
    definitions = elf.get_section_by_name(".gnu.version_d")
    requirements = elf.get_section_by_name(".gnu.version_r")
    defined, required, indices = [], [], {}

    def register(index, version):
        need(index >= 2 and index not in indices, "ambiguous dynamic symbol version index")
        indices[index] = version

    for section, option, count in ((definitions, "DT_VERDEF", "DT_VERDEFNUM"),
                                   (requirements, "DT_VERNEED", "DT_VERNEEDNUM")):
        need((section is not None) == (option in tags), "dynamic version section differs from its tag")
        if section is not None:
            need(tags[option] == [section["sh_addr"]] and tags.get(count) == [section.num_versions()],
                 "invalid dynamic version address or count")
    if definitions is not None:
        for row, auxiliaries in definitions.iter_versions():
            names = tuple(aux.name for aux in auxiliaries)
            record = (row["vd_version"], row["vd_flags"], row["vd_hash"], names)
            defined.append(record)
            if row["vd_ndx"] != 1:
                register(row["vd_ndx"], ("definition", names[0]))
    if requirements is not None:
        for row, auxiliaries in requirements.iter_versions():
            entries = []
            for aux in auxiliaries:
                entries.append((aux.name, aux["vna_hash"], aux["vna_flags"]))
                register(aux["vna_other"], ("requirement", row.name, aux.name))
            required.append((row.name, row["vn_version"], tuple(sorted(entries))))
    return Counter(defined), Counter(required), indices


def interface(path):
    from elftools.elf.elffile import ELFFile

    with path.open("rb") as stream:
        elf = ELFFile(stream)
        need(elf["e_type"] == "ET_DYN", "expected a same-run ET_DYN output")
        dyn, = [segment for segment in elf.iter_segments() if segment["p_type"] == "PT_DYNAMIC"]
        needed, sonames, tags, paths = [], [], {}, []
        for tag in dyn.iter_tags():
            tags.setdefault(tag["d_tag"], []).append(tag["d_val"])
            if tag["d_tag"] == "DT_NEEDED":
                needed.append(tag.needed)
            elif tag["d_tag"] == "DT_SONAME":
                sonames.append(tag.soname)
            elif tag["d_tag"] in ("DT_RPATH", "DT_RUNPATH"):
                paths.append((tag["d_tag"], getattr(tag, tag["d_tag"][3:].lower())))
        need(len(sonames) == 1 and sonames[0], "same-run DSO must have one SONAME")
        definitions, requirements, indices = version_tables(elf, tags)
        symbols = elf.get_section_by_name(".dynsym")
        strings = elf.get_section(symbols["sh_link"]) if symbols is not None else None
        need(symbols is not None and symbols["sh_type"] == "SHT_DYNSYM"
             and tags.get("DT_SYMTAB") == [symbols["sh_addr"]]
             and tags.get("DT_SYMENT") == [symbols["sh_entsize"]]
             and tags.get("DT_STRTAB") == [strings["sh_addr"]]
             and tags.get("DT_STRSZ") == [strings["sh_size"]], "invalid dynamic symbol table")
        versym = elf.get_section_by_name(".gnu.version")
        need((versym is not None) == ("DT_VERSYM" in tags), "dynamic symbol version table differs from its tag")
        if versym is not None:
            need(tags["DT_VERSYM"] == [versym["sh_addr"]] and versym.num_symbols() == symbols.num_symbols(),
                 "invalid dynamic symbol version table")
        else:
            need(not indices, "missing dynamic symbol versions")

        rows = Counter()
        for index, sym in enumerate(symbols.iter_symbols()):
            ndx = versym.get_symbol(index)["ndx"] if versym is not None else ("VER_NDX_LOCAL" if index == 0 else "VER_NDX_GLOBAL")
            if isinstance(ndx, int):
                key = ndx & 0x7fff
                need(key in indices, "unbound dynamic symbol version")
                version = (indices[key], bool(ndx & 0x8000))
            else:
                version = (ndx, False)
            # Preserve the entire st_other byte, including architecture-specific bits.
            offset = symbols["sh_offset"] + index * symbols["sh_entsize"] + (13 if elf.elfclass == 32 else 5)
            stream.seek(offset)
            other = stream.read(1)
            need(len(other) == 1, "truncated dynamic symbol")
            rows[(sym.name, version, sym["st_info"]["type"], sym["st_info"]["bind"], other,
                  sym["st_size"], sym["st_shndx"] != "SHN_UNDEF")] += 1
        return (elf.elfclass, elf.little_endian, elf["e_machine"], sonames[0], tuple(needed),
                definitions, requirements, rows, tuple(paths),
                tuple((key, tuple(tags.get(key, ()))) for key in ("DT_FLAGS", "DT_FLAGS_1")))


def require_same_interface(before, after, soname):
    from elftools.common.exceptions import ELFError

    try:
        old, new = interface(before), interface(after)
    except (ELFError, KeyError, TypeError, IndexError) as error:
        raise ValueError(f"invalid same-run DSO interface: {soname}") from error
    need(old[3] == new[3] == soname, f"same-run DSO SONAME differs: {soname}")
    for label, indexes in (("target ABI or DT_NEEDED", (0, 1, 2, 4)),
                           ("version definitions or requirements", (5, 6)), ("dynamic symbols", (7,)),
                           ("RPATH, RUNPATH or dynamic flags", (8, 9))):
        need(all(old[i] == new[i] for i in indexes), f"same-run DSO {label} differ: {soname}")
