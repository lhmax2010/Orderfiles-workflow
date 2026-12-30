"""Count file-backed executable pages for a fixed set of Baseline spans."""
from pathlib import Path


def outline_pages(target, names, aliases, spans_for_alias, *, include_spans=False):
    from identity import ELF, owned_functions, source_prefix_matches

    plain = {n.rsplit(";", 1)[-1] for n in names if n not in aliases}
    _, train = owned_functions(target.training, plain)
    _, release = owned_functions(target.release, plain)
    spans, missing = set(), []

    def side(rows):
        return [{"tu": tu[0], "source_sha256": tu[1], "object": object_name, "input_section": label,
                 "output_section": output, "address": address, "size": size}
                for _, _, tu, object_name, output, address, size, label in sorted(rows)]

    evidence = {}
    for identity in names:
        if identity in aliases:
            proof = spans_for_alias.get(identity, {})
            if proof.get("verdict") == "PROVEN_ALIAS_GROUP":
                site = proof["release"]
                spans.add((site["address"], site["size"]))
            else:
                missing.append(identity)
            continue
        prefix, _, name = identity.rpartition(";")
        available = train[name]
        t = [row for row in available if not prefix or
             source_prefix_matches(target.training, row[0], row[1], prefix)]
        r = [row for row in release[name] if len(t)==1 and row[2]==t[0][2]]
        if len(t) == 1 and len(r) == 1:
            spans.add((r[0][5], r[0][6]))
        else:
            missing.append(identity)
        if len(available)!=1 or len(release[name])!=1 or len(t)!=1 or len(r)!=1:
            evidence[identity] = {"training": side(available), "release": side(release[name]),
                                  "exact_training_tu_count": len(t), "exact_release_tu_count": len(r)}
    pages=set()
    elf=ELF(target.release["elf"])
    try:
        for start, size in spans:
            offsets=[offset+start-address for address,offset,length in elf.exec_segments
                     if address<=start<start+size<=address+length]
            if len(offsets)!=1:
                raise ValueError("code span does not bind one file-backed executable LOAD segment")
            begin,=offsets
            pages.update(range(begin//4096,(begin+size-1)//4096+1))
    finally:
        elf.data.close()
    result = {"observed":len(names),"known_outline_identities":len(names)-len(missing),
            "unbound_identities":missing,"distinct_outline_spans":len(spans),
            "file_pages":sorted(pages),"baseline_pages":len(pages),
            "eligible_for_placement_claim":False}
    if include_spans:
        result["baseline_spans"] = sorted(spans)
    return result, evidence


def pages_for_layout(base, candidate, spans):
    from arm_gate import text_section_keys
    from identity import ELF, parse_map
    from provenance import artifact, need

    mapped = []
    for layout in (base, candidate):
        elf = ELF(artifact(Path("."), layout["elf"]))
        try:
            rows = parse_map(artifact(Path("."), layout["map"]).read_text())
            mapped.append((dict(text_section_keys(elf, rows)), tuple(elf.exec_segments)))
        finally:
            elf.data.close()
    (original, _), (ordered, segments) = mapped
    need(original.keys() == ordered.keys(), "layout changed the stable .text input inventory")
    starts = sorted((row.address, row.address + row.size, key) for key, row in original.items())
    output = set()
    for start, size in spans:
        owners = [(lo, key) for lo, hi, key in starts if lo <= start < start+size <= hi]
        need(len(owners) == 1, "baseline outline has no unique retained input section")
        address, key = owners[0]
        moved = ordered[key]
        need(moved.size == original[key].size, "an observed input changed size")
        target = moved.address + start - address
        originals = [offset + target - vma for vma, offset, count in segments
                     if vma <= target < target+size <= vma+count]
        need(len(originals) == 1, "mapped outline is not file backed")
        begin, = originals
        output.update(range(begin//4096, (begin+size-1)//4096+1))
    return len(output)
