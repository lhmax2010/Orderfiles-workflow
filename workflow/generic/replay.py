"""Replay the same LLD archive and verify layout plus a bounded dynamic ABI signature."""
from collections import defaultdict
from hashlib import sha256
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import tarfile

from identity import ELF, functions, image, parse_map
from provenance import command, digest, need, sha

SYMBOL = re.compile(r"^\s*\d+:\s+[0-9a-f]+\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$", re.M)
DYNAMIC = {"NEEDED", "SONAME", "RPATH", "RUNPATH", "FLAGS", "FLAGS_1"}

ARCHIVE_INPUT = re.compile(r"(.+)\((.+)\)")


def extract_closure(stream, folder):
    if callable(getattr(tarfile, "data_filter", None)):
        stream.extractall(folder, filter="data")
        return

    # Older Python 3.10 builds lack the extraction filter. LLD closures need only data files.
    folder.mkdir(parents=True, exist_ok=False)
    for member in stream:
        relative = PurePosixPath(member.name)
        need(relative.parts and not relative.is_absolute() and ".." not in relative.parts
             and (member.isfile() or member.isdir()), "unsafe LLD archive member")
        target = folder.joinpath(*relative.parts)
        if member.isdir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            with stream.extractfile(member) as source, target.open("xb") as output:
                shutil.copyfileobj(source, output)


def closure_paths(root, cwd, label):
    options = {(root / label.lstrip("/")).resolve(), (root / str(cwd / label).lstrip("/")).resolve()}
    return {path for path in options if path.is_relative_to(root) and path.is_file()}


def archive_index(archive):
    """Index GNU (including thin) and BSD ar members by their exact LLD name."""
    invalid = f"invalid closure archive: {archive.name}"
    members, names = defaultdict(list), {}
    with archive.open("rb") as stream:
        magic = stream.read(8)
        need(magic in (b"!<arch>\n", b"!<thin>\n"), invalid)
        thin = magic == b"!<thin>\n"
        end = archive.stat().st_size
        while header := stream.read(60):
            size_field = header[48:58].strip()
            need(len(header) == 60 and header[58:] == b"`\n" and size_field.isdigit(), invalid)
            raw, size = header[:16].rstrip(b" "), int(size_field)
            metadata = raw in (b"/", b"//", b"/SYM64/")
            offset = stream.tell()
            next_header = offset if thin and not metadata else offset + size + size % 2
            need(next_header <= end, invalid)
            if raw == b"//":
                start = 0
                for entry in stream.read(size).splitlines(keepends=True):
                    if entry.endswith(b"/\n"):
                        names[start] = entry[:-2]
                    start += len(entry)
            elif not metadata:
                if raw.startswith(b"#1/"):
                    length = raw[3:]
                    need(not thin and length.isdigit() and 0 < int(length) <= size, invalid)
                    length = int(length)
                    name = stream.read(length).rstrip(b"\0")
                    offset, size = offset + length, size - length
                elif raw.startswith(b"/"):
                    need(raw[1:].isdigit() and int(raw[1:]) in names, invalid)
                    name = names[int(raw[1:])]
                else:
                    name = raw.removesuffix(b"/")
                members[name.decode(errors="surrogateescape")].append((offset, size))
            stream.seek(next_header)
    return thin, members


def archive_member_sha(root, archive, member, thin, coordinates):
    if thin:
        # A thin archive resolves relative names from its own directory.
        path = (root / member.lstrip("/") if member.startswith("/") else archive.parent / member).resolve()
        need(path.is_relative_to(root) and path.is_file(), f"thin archive member missing from closure: {member}")
        return sha(path)
    offset, remaining = coordinates
    hasher = sha256()
    with archive.open("rb") as stream:
        stream.seek(offset)
        while remaining:
            block = stream.read(min(remaining, 1024 * 1024))
            need(block, f"truncated closure archive member: {member}")
            hasher.update(block)
            remaining -= len(block)
    return hasher.hexdigest()


def unregistered_definitions(root, record, names, scratch):
    """Find hidden same-name definitions outside the registered project objects."""
    registered = {row["sha256"] for row in record["objects"].values()}
    found = defaultdict(set)

    def scan(path, label):
        with path.open("rb") as stream:
            head = stream.read(20)
        if head.startswith(b"\x7fELF") and len(head) == 20:
            need(head[5] in (1, 2), "invalid ELF byte order in linker closure")
            kind = int.from_bytes(head[16:18], "little" if head[5] == 1 else "big")
            if kind == 3 or kind == 1 and sha(path) not in registered:
                elf = ELF(path)
                try:
                    for symbol in elf.symbols(dynamic=kind == 3, wanted=names) or ():
                        if symbol.section > 0 and (kind == 1 or symbol.binding != 0):
                            found[symbol.name].add(label)
                finally:
                    elf.data.close()
        return head

    for path in root.rglob("*"):
        if not path.is_file():
            continue
        label = path.relative_to(root).as_posix()
        head = scan(path, label)
        if not head.startswith(b"!<arch>\n"):
            continue
        _, members = archive_index(path)
        with path.open("rb") as stream:
            for member, ranges in members.items():
                for offset, length in ranges:
                    stream.seek(offset)
                    if stream.read(4) == b"\x7fELF":
                        stream.seek(offset)
                        scratch.write_bytes(stream.read(length))
                        scan(scratch, f"{label}({member})")
    scratch.unlink(missing_ok=True)
    return found


def cross_closure_definitions(training, training_record, release, release_record, names, scratch):
    before = unregistered_definitions(training, training_record, names, scratch)
    after = unregistered_definitions(release, release_record, names, scratch)
    return {name: sorted(before[name] | after[name]) for name in before.keys() | after.keys()}


def bind_closure_objects(root, release):
    extracted, archives = None, {}
    for label, obj in release["objects"].items():
        cwd = obj["tu"][0]
        cwd = release.get("build_roots", {}).get(cwd, cwd)
        mismatch = f"Release ET_REL differs from captured closure: {label}"
        archive_input = ARCHIVE_INPUT.fullmatch(label)
        if archive_input is None:
            matched = [path for path in closure_paths(root, cwd, label) if sha(path) == obj["sha256"]]
            need(len(matched) == 1, mismatch)
            continue
        if extracted is None:
            extracted = {row.input.rsplit(":(", 1)[0]
                         for row in parse_map(release["map"].read_text()).values()}
        need(label in extracted, f"archive member has no extracted input in the Release Map: {label}")
        archive_label, member = archive_input.groups()
        candidates = closure_paths(root, cwd, archive_label)
        need(len(candidates) == 1, f"archive path is missing or ambiguous in the closure: {archive_label}")
        archive, = candidates
        if archive not in archives:
            archives[archive] = archive_index(archive)
        thin, members = archives[archive]
        entries = members.get(member, ())
        need(len(entries) == 1, f"archive member is missing or ambiguous in the closure: {label}")
        need(archive_member_sha(root, archive, member, thin, entries[0]) == obj["sha256"], mismatch)


def unpack(archive, folder, release):
    with tarfile.open(archive) as stream:
        extract_closure(stream, folder)
    response = list(folder.rglob("response.txt"))
    need(len(response) == 1, "closure must have one response.txt")
    response, = response
    root = response.parent
    args = shlex.split(response.read_text())
    need(args[:2] == ["--chroot", "."] and "-shared" in args, "expected a chrooted shared-LLD replay")
    blocked = ("--symbol-ordering-file", "--irpgo-profile", "--bp-startup-sort", "--bp-compression-sort",
               "--reproduce", "--why-extract", "--dependency-file", "--time-trace")
    need(not any(arg.startswith(("@", *blocked)) for arg in args), "response has existing layout or output side effects")
    map_name = release["map"].name
    need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.map", map_name), "invalid locked Map basename")
    for i, arg in enumerate(args):
        if arg in ("-Map", "--Map"):
            need(i+1 < len(args) and args[i+1] == map_name, "unapproved captured map output")
        elif arg.startswith(("-Map", "--Map")):
            need(arg in (f"-Map={map_name}", f"--Map={map_name}"), "unapproved captured map output")
    bind_closure_objects(root.resolve(), release)
    return root, sha(response)


def link(tool, root, folder, name, order=None):
    folder.mkdir()
    argv = [tool, "@response.txt", "--no-demangle", "-o", folder/name, "-Map", folder/"link.map"]
    used_order = None
    if order:
        staged = root/"generic-approved.order"
        need(not staged.exists(), "archive unexpectedly includes a generated Orderfile")
        staged.write_bytes(order.read_bytes())
        used_order = sha(staged)
        argv.append("--symbol-ordering-file=" + staged.name)
    result = command(argv, cwd=root)
    need(not re.search(r"warning:.*(?:symbol ordering|symbol-ordering|duplicate ordered symbol|unable to order)", result.stderr, re.I),
         "LLD emitted a symbol order warning")
    (folder/"link.log").write_text(result.stdout + result.stderr)
    elf = folder/name
    bid, sections = image(elf, 3)
    need(bid, "replay ELF has no GNU Build ID")
    return {"elf_sha256": sha(elf), "map_sha256": sha(folder/"link.map"), "build_id": bid,
            "response_sha256": sha(root/"response.txt"), "used_order_sha256": used_order,
            "exec_sections": sections}


def abi(elf, readelf):
    text = command([readelf, "--wide", "--dyn-syms", "--dynamic", elf]).stdout
    entries = sorted((size, typ, bind, visibility, "UND" if sec == "UND" else "DEF", name)
                     for size, typ, bind, visibility, sec, name in SYMBOL.findall(text) if name)
    need(entries and "Dynamic section" in text, "cannot read the ELF dynamic ABI")
    dynamic = re.findall(r"\((\w+)\)\s+([^\n]+)", text)
    return entries, [(tag, value.strip()) for tag, value in dynamic if tag in DYNAMIC]


def places(folder, name, order, *, aliases=None, canonical_alias_input=None, alias_witnesses=None):
    found = functions(folder/name, set(order))
    _, exec_sections = image(folder/name, 3)
    mapped, input_rows = defaultdict(set), defaultdict(set)
    for row in parse_map((folder/"link.map").read_text()).values():
        if row.output in exec_sections:
            for symbol, addr, _ in row.symbols:
                if symbol in found:
                    for section, start, _ in found[symbol]:
                        if section == row.output and addr in (start, start | 1) and row.address <= start < row.address + row.size:
                            mapped[symbol].add((section, start))
                            if aliases:
                                input_rows[symbol].add((row.row, row.input))
    spans = []
    for symbol in order:
        definitions = found[symbol]
        need(len(definitions) == 1, f"ambiguous linked location: {symbol}")
        sec, addr, size = next(iter(definitions))
        need((sec, addr) in mapped[symbol], f"no Map/ELF placement for {symbol}")
        spans.append((sec, addr, size))
    if not aliases:
        return spans
    values = defaultdict(set)
    if alias_witnesses is not None:
        elf = ELF(folder/name)
        try:
            for symbol in elf.symbols(wanted={symbol for group in aliases for symbol in group}) or ():
                if symbol.type == 2 and symbol.size and 0 < symbol.section < len(elf.sections):
                    values[symbol.name].add((symbol.section, symbol.value, symbol.size))
        finally:
            elf.data.close()
    seen, additional = set(), set()
    positions = {symbol: index for index, symbol in enumerate(order)}
    for members, label in aliases.items():
        need(all(symbol in positions for symbol in members), "alias name missing from linked ranks")
        indices = [positions[name] for name in members]
        first = min(indices)
        need(indices == list(range(first, first+len(members))) and not seen.intersection(indices),
             "alias ranks must form one contiguous entity")
        coordinates = {spans[i] for i in indices}
        row_sets = [input_rows[name] for name in members]
        need(len(coordinates) == 1 and all(len(rows) == 1 and rows == row_sets[0] for rows in row_sets),
             "linked aliases do not share their proven Map input")
        linked_label = next(iter(row_sets[0]))[1]
        if canonical_alias_input:
            label, linked_label = canonical_alias_input(label), canonical_alias_input(linked_label)
        need(linked_label == label, "linked aliases do not share their proven Map input")
        if alias_witnesses is not None:
            need(len(values[members[0]]) == 1 and all(values[name] == values[members[0]] for name in members),
                 "linked alias ELF symbol addresses or states differ")
            section, address, size = spans[first]
            alias_witnesses[members[0]] = {"members": list(members), "output": section,
                                           "address": address, "size": size, "input": linked_label}
        seen.update(indices)
        additional.update(indices[1:])
    return [span for i, span in enumerate(spans) if i not in additional]


def layout(root, name, order, readelf, *, aliases=None, canonical_alias_input=None, alias_placement=False):
    base, variant = root/"baseline", root/"ordered"
    abi_ref = abi(base/name, readelf)
    need(abi_ref == abi(variant/name, readelf), "dynamic ABI or dependency signature changed")
    witnesses = {} if alias_placement else None
    before = places(base, name, order, aliases=aliases, canonical_alias_input=canonical_alias_input)
    after = places(variant, name, order, aliases=aliases, canonical_alias_input=canonical_alias_input,
                   alias_witnesses=witnesses)
    by_section = defaultdict(list)
    for (original, _, _), (placed, address, _) in zip(before, after, strict=True):
        need(original == placed, "function changed output section")
        by_section[placed].append(address)
    need(all(addresses == sorted(set(addresses)) for addresses in by_section.values()),
         "actual LLD order does not match Release ranks inside output sections")
    def pages(spans, size):
        return len({page for _, address, length in spans
                    for page in range(address//size, (address+length-1)//size+1)})
    result = {"abi_sha256": digest(abi_ref), "placed_ranks": len(after), "counts_by_output_section": {
        section: len(addresses) for section, addresses in sorted(by_section.items())},
        "ranked_virtual_pages": {label: {str(size): pages(spans, size) for size in (4096, 65536)}
                                 for label, spans in (("baseline", before), ("ordered", after))},
        "addresses_changed": sum(old[1] != new[1] for old, new in zip(before, after, strict=True)),
        "elf_sha256": {"baseline": sha(base/name), "ordered": sha(variant/name)},
        "map_sha256": {"baseline": sha(base/"link.map"), "ordered": sha(variant/"link.map")}}
    if witnesses is not None:
        representatives = [symbol for symbol in order if symbol in witnesses]
        addresses = [witnesses[symbol]["address"] for symbol in representatives]
        need(addresses == sorted(set(addresses)), "alias representative addresses were placed out of order")
        result["alias_placement"] = {"status": "PASS", "representative_order": representatives, "groups": witnesses}
    return result
