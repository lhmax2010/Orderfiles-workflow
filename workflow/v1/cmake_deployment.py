"""Bind approved DALi install-time RUNPATH edits to native bytes."""

from contextlib import contextmanager
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from deployment import dynamic_entries
from identity import ELF
from provenance import descriptor, need, sha

EDIT = "CMAKE_INSTALL_RPATH_EDIT"
ADAPTOR_PLUGINS = {"libdali3-adaptor-gles.so", "libdali3-adaptor-application-normal.so"}
UI_COMPONENTS = "libdali3-ui-components.so.3"


def requires_edit(profile, name):
    return (profile["package"] == "dali3-adaptor" and name in ADAPTOR_PLUGINS
            or profile["package"] == "dali3-ui-foundation" and name == UI_COMPONENTS)


def runpath(path):
    elf = ELF(path)
    try:
        dynamic, = [section for section in elf.sections if section.name == ".dynamic"]
        entries, _ = dynamic_entries(elf, dynamic)
        offset, = [value for tag, value in entries if tag == 29]
        strings = elf.sections[dynamic.link]
        need(strings.name == ".dynstr", "RUNPATH does not belong to .dynstr")
        value = elf.string(elf.slice(strings.offset, strings.size), offset)
        return strings.offset + offset, value
    finally:
        elf.data.close()


def verify_edit_bytes(before, after, original, edited, wanted):
    start, value = original
    stop = start + len(value.encode()) + 1
    need(len(before) == len(after) and 0 <= start < stop <= len(before) and
         before[:start] == after[:start] and before[stop:] == after[stop:],
         "CMake edited bytes outside the DT_RUNPATH string")
    need(edited == (start, wanted) and wanted != value, "CMake did not set its installation RUNPATH")
    return [start, stop]


def install_command(text, log, source, installed, build_root):
    """Require both the generated edit and the recorded install of this file."""
    dest = str(installed.parent)
    command = re.compile(r'file\(INSTALL DESTINATION "' + re.escape(dest)
                         + r'" TYPE SHARED_LIBRARY FILES((?:\s+"[^"]+")+)\s*\)')
    installs = [entry for entry in command.finditer(text)
                if str(source) in re.findall(r'"([^"]+)"', entry[1])]
    need(len(installs) == 1, "missing unique CMake file(INSTALL)")
    stanza = re.split(r"file\(INSTALL\b", text[installs[0].end():], maxsplit=1)[0]
    installed = installed.with_name(source.name)
    target = "$ENV{DESTDIR}" + str(installed)
    command = re.compile(r'file\(RPATH_CHANGE\s+FILE "\$ENV\{DESTDIR\}' + re.escape(str(installed))
                         + r'"\s+OLD_RPATH "([^"]*)"\s+NEW_RPATH "([^"]*)"\)')
    matches = list(command.finditer(stanza))
    if not matches:
        loop = re.compile(r'foreach\(file((?:\s+"\$ENV\{DESTDIR\}[^"]+")+)\s*\)\s*'
                          r'if\(EXISTS "\$\{file\}" AND\s*NOT IS_SYMLINK "\$\{file\}"\)\s*'
                          r'(file\(RPATH_CHANGE\s+FILE "\$\{file\}"\s+OLD_RPATH "([^"]*)"\s+NEW_RPATH "([^"]*)"\))')
        matches = [entry for entry in loop.finditer(stanza) if target in re.findall(r'"([^"]+)"', entry[1])]
    need(len(matches) == 1, "missing unique CMake file(RPATH_CHANGE)")
    edit = matches[0]
    old, new = edit.groups()[-2:]
    need(new == "" and old.endswith(":") and re.fullmatch(r"[-A-Za-z0-9_./+]+:", old)
         and Path(old[:-1]).is_relative_to(build_root) and ".." not in Path(old[:-1]).parts,
         "unapproved CMake RUNPATH operand")
    lines = log.splitlines()
    positions = [index for index, line in enumerate(lines) if "Executing(%install):" in line]
    need(len(positions) == 1, "missing unique RPM install log")
    witnessed = re.compile(r"-- Installing: (/[^ ]+/BUILDROOT/[^ /]+)" + re.escape(str(installed)) + r"$")
    logs = [(i + 1, match[1]) for i, line in enumerate(lines) if i > positions[0] and (match := witnessed.search(line))]
    need(len(logs) == 1, "missing CMake install log for edited RUNPATH")
    line, root = logs[0]
    calls = [entry for entry in lines[positions[0]:line] if
             re.search(r"\+ /\S*/?make DESTDIR=" + re.escape(root) + r" (?:.* )?install$", entry)]
    need(len(calls) == 1, "missing CMake install command for edited RUNPATH")
    return {"old_rpath": old, "new_rpath": new, "command": edit.group(), "install_log_line": line}


@contextmanager
def linked_for_deployment(profile, worker, guest_root, row, linked, installed, log):
    """Replay the captured command on a private copy, then keep the normal RPM gate."""
    if not requires_edit(profile, row["soname"]):
        yield linked, None
        return
    from admission import guest_file
    from bootstrap import guest

    source = Path(guest_root) / row["output"]
    linked = Path(linked)
    need(sha(linked) == row["output_sha256"], "edited CMake source differs from captured link")
    script = guest_file(worker, str(source.parent/"cmake_install.cmake"))
    proof = install_command(script.read_text(), log, source, Path(installed), Path(guest_root))
    original = runpath(linked)
    wanted = str(Path(installed).parent)
    need(original[1] == wanted + ":" + proof["old_rpath"], "original RUNPATH differs from CMake installation recipe")
    cmake = "/usr/bin/cmake"
    before = linked.read_bytes()
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        copy = folder/"link.elf"
        copy.write_bytes(before)
        (folder/"edit.cmake").write_text(
            f'file(RPATH_CHANGE FILE "/tmp/edit/link.elf" OLD_RPATH "{proof["old_rpath"]}" NEW_RPATH "")\n')
        guest(worker, [cmake, "-P", "/tmp/edit/edit.cmake"], ("--bind", str(folder), "/tmp/edit"))
        proof.update(status=EDIT, source_sha256=sha(linked), replay_sha256=sha(copy),
                     cmake=descriptor(guest_file(worker, cmake)), script=descriptor(script),
                     original_runpath=original[1], installed_runpath=wanted,
                     byte_range=verify_edit_bytes(before, copy.read_bytes(), original, runpath(copy), wanted))
        yield copy, proof


def require_same_edit(reference, candidate):
    fields = ("status", "old_rpath", "new_rpath", "original_runpath", "installed_runpath")
    need(reference is not None and candidate is not None and reference["status"] == EDIT
         and all(reference[k] == candidate[k] for k in fields),
         "CMake install RUNPATH edit differs between A and instrumentation")
