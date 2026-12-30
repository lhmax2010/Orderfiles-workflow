"""Validate the Common deployment rule and GLib's scoped Meson RUNPATH change."""
from hashlib import sha256
from pathlib import PurePosixPath
import re
import shlex

from identity import ELF, image
from provenance import need

ORIGIN = "$ORIGIN/../"
RPATH_TAGS = {15: "DT_RPATH", 29: "DT_RUNPATH"}
NOTE = ".note.gnu.build-id"


def allocated(elf):
    """Use the same section metadata and SHF_ALLOC scope as Common native Eina."""
    _, section_offset = elf.unpack("II", 28)
    section_width, = elf.unpack("H", 46)
    result = {}
    for index, section in enumerate(elf.sections):
        if not section.flags & 2:
            continue
        need(section.name not in result, "duplicate allocated section name")
        alignment, = elf.unpack("I", section_offset + index * section_width + 32)
        metadata = (section.kind, section.address, section.offset, section.size, section.flags, alignment)
        data = None if section.kind == 8 else elf.slice(section.offset, section.size)
        result[section.name] = metadata, data
    return result


def dynamic_entries(elf, section):
    need(section.kind == 6 and section.entry_size == 8 and section.size % 8 == 0,
         "invalid ELF32 dynamic section")
    entries = [elf.unpack("II", section.offset + i) for i in range(0, section.size, 8)]
    first_null = next((i for i, (tag, _) in enumerate(entries) if tag == 0), len(entries))
    trailer = entries[first_null:]
    need(trailer and all(tag == 0 for tag, _ in trailer), "invalid DT_NULL tail")
    return entries[:first_null], trailer


def removed_runpath(before, after, allowed_dirs, prove_origin=None):
    left, right = [next(s for s in elf.sections if s.name == ".dynamic") for elf in (before, after)]
    need(left.address == right.address and left.size == right.size, ".dynamic address or size changed")
    original, old_nulls = dynamic_entries(before, left)
    remaining, new_nulls = dynamic_entries(after, right)
    removed = []
    need(0 < left.link < len(before.sections) and 0 < right.link < len(after.sections)
         and before.sections[left.link].name == after.sections[right.link].name == ".dynstr",
         ".dynamic does not reference the verified .dynstr")
    strings = before.sections[left.link]
    table = before.slice(strings.offset, strings.size)
    for tag, value in original:
        if tag not in RPATH_TAGS:
            continue
        path = before.string(table, value)
        components = path.split(":")
        record = {"tag": RPATH_TAGS[tag], "value": path, "string_offset": value}
        if prove_origin and all(component.startswith("$ORIGIN/") for component in components):
            record["components"] = prove_origin(components)
        else:
            need(all(component.startswith(ORIGIN) and component[len(ORIGIN):] in allowed_dirs
                     for component in components),
                 f"removed {RPATH_TAGS[tag]} points outside the verified build directories")
        removed.append(record)
    need(removed and remaining == [entry for entry in original if entry[0] not in RPATH_TAGS],
         "dynamic entries changed beyond ordered RUNPATH/RPATH deletion")
    # Meson moves the deleted entry after the old terminator and zeroes d_tag
    # while leaving its ignored d_val (the original .dynstr offset) unchanged.
    moved = [(0, value) for path_tag in RPATH_TAGS for tag, value in original if tag == path_tag]
    need(all(entry == (0, 0) for entry in old_nulls) and new_nulls == old_nulls + moved,
         "dynamic trailer differs from Meson's exact DT_NULL transformation")
    return {"status": "VERIFIED_MESON_BUILD_RUNPATH_REMOVAL", "address": left.address, "size": left.size,
            "removed": removed, "unchanged_entry_count": len(remaining), "extra_dt_null": len(moved)}


def seed_evidence(rows, filename, package, rpm_arch, libdir):
    invocations = []
    target_lines = []
    for ordinal, line in enumerate(rows, 1):
        invocation = re.fullmatch(r"\[\s*\d+s\] \+ (/usr/lib/rpm/find-debuginfo\.sh .+)", line)
        if invocation:
            args = shlex.split(invocation[1])
            if args.count("--build-id-seed") == 1:
                index = args.index("--build-id-seed") + 1
                if index < len(args) - 1 and re.fullmatch(r"[0-9][A-Za-z0-9_.+~]*-[A-Za-z0-9_.+~]+", args[index]):
                    invocations.append((ordinal, args[index], PurePosixPath(args[-1])))
        processed = re.fullmatch(r"\[\s*\d+s\] extracting debug info from (/.+)", line)
        if processed:
            path = PurePosixPath(processed[1])
            if path.name == filename and path.parent.parts[-len(libdir.parts):] == libdir.parts:
                target_lines.append((ordinal, path))
    need(len(invocations) == len(target_lines) == 1,
         "packaged Build ID changed without unique observed target seed processing")
    ordinal, seed, build_dir = invocations[0]
    processed_line, path = target_lines[0]
    need(build_dir.name == f"{package}-{seed.rsplit('-', 1)[0]}" and build_dir.parent.name == "BUILD"
         and path == build_dir.parent.parent/"BUILDROOT"/f"{package}-{seed}.{rpm_arch}"/libdir/filename
         and processed_line > ordinal, "seed invocation does not match the target RPM build root")
    return {"seed": seed, "command_log_line": ordinal, "target_log_line": processed_line}


def deployment_sections(linked, payload, log, *, package, rpm_arch, libdir, build_directories=(), packaged_filename=None, prove_origin=None):
    libdir = PurePosixPath(libdir)
    need(not libdir.is_absolute() and ".." not in libdir.parts and libdir.parts,
         "invalid RPM library directory")
    need(all(re.fullmatch(r"[A-Za-z0-9_.+-]+", name) and name not in (".", "..")
             for name in build_directories), "invalid registered build directory")
    link_id, _ = image(linked, 3)
    rpm_id, _ = image(payload, 3)
    need(all(re.fullmatch("[0-9a-f]{40}", bid or "") for bid in (link_id, rpm_id)),
         "BASELINE_PROVIDER_BUILD_ID_REQUIRED: missing SHA-1 Build ID")
    before, after = ELF(linked), ELF(payload)
    try:
        pre, post = allocated(before), allocated(after)
        need(pre.keys() == post.keys() and NOTE in pre and ".dynamic" in pre
             and all(pre[name][0] == post[name][0] for name in pre),
             "RPM processing changed SHF_ALLOC inventory or section metadata")
        left_note, right_note = pre[NOTE][1], post[NOTE][1]
        gnu_note = b"\x04\x00\x00\x00\x14\x00\x00\x00\x03\x00\x00\x00GNU\x00"
        need(left_note == gnu_note + bytes.fromhex(link_id) and right_note == gnu_note + bytes.fromhex(rpm_id),
             "unexpected data in GNU Build ID note")
        for name in pre.keys() - {NOTE, ".dynamic"}:
            need(pre[name][1] == post[name][1], f"RPM processing changed SHF_ALLOC bytes: {name}")
        dynamic = ({"status": "BYTE_IDENTICAL"} if pre[".dynamic"][1] == post[".dynamic"][1]
                   else removed_runpath(before, after, build_directories, prove_origin))
        note = seed_evidence(log.splitlines(), packaged_filename or linked.name, package, rpm_arch, libdir) if link_id != rpm_id else None
        return {"status": "PASS", "link_build_id": link_id, "packaged_build_id": rpm_id,
                "build_id_seed": note, "dynamic": dynamic, "shf_alloc_count": len(pre),
                "identical_allocated_sections": {
                    name: None if data is None else sha256(data).hexdigest()
                    for name, (_, data) in pre.items() if name not in {NOTE, ".dynamic"}}}
    finally:
        before.data.close()
        after.data.close()


def unidentified_stock_pair(linked, payload, build_directories=(), prove_origin=None):
    """Only preflight may identify a stock variant without a GNU note."""
    need(all(image(path, 3)[0] is None for path in (linked, payload)), "stock evidence has a Build ID")
    before, after = ELF(linked), ELF(payload)
    try:
        left, right = allocated(before), allocated(after)
        need(NOTE not in left and left.keys() == right.keys() and ".dynamic" in left
             and all(left[key][0] == right[key][0] for key in left), "stock SHF_ALLOC metadata differs")
        need(all(left[key][1] == right[key][1] for key in left if key != ".dynamic"),
             "stock allocated bytes differ")
        if left[".dynamic"][1] != right[".dynamic"][1]:
            return removed_runpath(before, after, build_directories, prove_origin)
    finally:
        before.data.close()
        after.data.close()
