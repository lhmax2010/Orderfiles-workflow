"""Prove exact LLD shared-input warnings against the linked local definition."""
from hashlib import sha256
from io import BytesIO
from pathlib import PurePosixPath
import re
import tarfile

from elftools.elf.elffile import ELFFile
from identity import image, owned_functions
from provenance import need, sha

WARNING = re.compile(r"ld\.lld: warning: ([A-Za-z0-9_+./-]+): unable to order shared symbol: (\S+)")


def warnings(text):
    result = []
    for line in text.splitlines():
        if not line.strip():
            continue
        hit = WARNING.fullmatch(line)
        need(hit, "unrecognized LLD candidate diagnostic")
        path, name = hit.groups()
        value = PurePosixPath(path)
        need(not value.is_absolute() and ".." not in value.parts and value.as_posix() == path,
             "unsafe warning input path")
        result.append((path, name))
    need(len(set(result)) == len(result), "duplicate shared-input warning")
    return result


def shared_definition(blob, name):
    payload = ELFFile(BytesIO(blob))
    need(payload.header["e_type"] == "ET_DYN" and payload.header["e_machine"] == "EM_ARM"
         and payload.elfclass == 32 and payload.little_endian, "warning input is not an ARM shared symbol provider")
    table = payload.get_section_by_name(".dynsym")
    need(table and any(sym.name == name and isinstance(sym["st_shndx"], int)
                       and sym["st_info"]["bind"] in ("STB_GLOBAL", "STB_WEAK")
                       for sym in table.iter_symbols()), "warning symbol is not defined by the shared input")


def prove(log, closure, root, members, release, candidate, candidate_map, ranks,
          baseline_spans, candidate_spans, *, canonical=None):
    """Call only after exact closure, alias-aware layout and rank checks succeed."""
    reported = warnings(log.read_text())
    need(len(ranks) == len(baseline_spans) == len(candidate_spans), "warning proof rank basis differs")
    need(len(set(ranks)) == len(ranks), "warning proof ranks are ambiguous")
    need(all(left[0] == right[0] for left, right in zip(baseline_spans, candidate_spans, strict=True)),
         "warning proof changed output section")
    for out_section in {span[0] for span in candidate_spans}:
        starts = [span[1] for span in candidate_spans if span[0] == out_section]
        # Aliases may share addresses, but the main layout gate already proved their coalescence.
        need(starts == sorted(starts), "warning definition did not land at its expected rank")
    _, sections = image(candidate, 3)
    modified = {**release, "elf": candidate, "map": candidate_map, "sections": sections}
    names = {name for _, name in reported}
    if not names:
        return []
    _, frozen = owned_functions(release, names)
    if canonical:
        modified["objects"] = {canonical(label): obj for label, obj in release["objects"].items()}
    _, placed = owned_functions(modified, names)
    proof = []
    with tarfile.open(closure) as tar:
        for path, name in reported:
            need(name in ranks and len(frozen[name]) == len(placed[name]) == 1,
                 "warning symbol lacks unique local ET_REL and Map placement")
            before, = frozen[name]
            after, = placed[name]
            rank = ranks.index(name)
            local_label = canonical(before[3]) if canonical else before[3]
            need(after[3] == local_label and before[2] == after[2]
                 and (after[4], after[5], after[6]) == candidate_spans[rank]
                 and (before[4], before[5], before[6]) == baseline_spans[rank]
                 and before[7].split(":(", 1)[1] == after[7].split(":(", 1)[1],
                 "warning definition has incorrect TU, input section or rank")
            # The frozen closure contains linker-read files, including the shared provider.
            need(path in members, "warning input is not in the frozen link closure")
            entry = tar.getmember(f"{root}/{path}")
            need(entry.isfile(), "warning input is not a regular closure member")
            with tar.extractfile(entry) as stream:
                blob = stream.read()
            need(sha256(blob).hexdigest() == members[path], "shared input bytes differ from the locked closure")
            shared_definition(blob, name)
            proof.append({"classification": "SHARED_ALIAS_PROVEN", "name": name, "rank": rank + 1,
                          "shared_input": path, "shared_sha256": members[path], "local_input": local_label,
                          "input_section": after[7].split(":(", 1)[1][:-1], "address": after[5],
                          "size": after[6], "log_sha256": sha(log)})
    return proof
