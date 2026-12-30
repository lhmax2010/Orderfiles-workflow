"""Read ELF SONAMEs without running product binaries."""
from pathlib import Path
from struct import unpack


def soname(path):
    from elftools.elf.elffile import ELFFile
    with path.open("rb") as stream:
        header = stream.read(18)
        if len(header) != 18 or header[:4] != b"\x7fELF" or header[5] != 1 or unpack("<H", header[16:])[0] != 3:
            return None
        stream.seek(0)
        dynamic = ELFFile(stream).get_section_by_name(".dynamic")
        if dynamic:
            names = [tag.soname for tag in dynamic.iter_tags("DT_SONAME")]
            if len(names) > 1:
                raise ValueError("ambiguous DT_SONAME")
            return next(iter(names), None)
    return None


def meson_installed_source(payload, outputs, log, libdir):
    """Follow Meson install and RPM rename records to the packaged debuglink name."""
    from pathlib import PurePosixPath
    import re
    from elftools.elf.elffile import ELFFile
    from provenance import need

    with payload.open("rb") as stream:
        section = ELFFile(stream).get_section_by_name(".gnu_debuglink")
        need(section is not None, "ambiguous variant lacks packaged debuglink")
        debug = section.data().split(b"\0", 1)[0].decode()
    names = {PurePosixPath(path).name for path in outputs.values()}
    need(len(names) == 1 and debug.endswith(".debug") and "/" not in debug,
         "ambiguous installed variant debuglink")
    basename, = names
    current = None
    installed = {}
    for line in log.splitlines():
        command = re.fullmatch(r"\[\s*\d+s\] \+ (?:\S*/)?meson install -C (\S+)(?: --no-rebuild)?", line)
        if command:
            current = PurePosixPath(command[1])
            continue
        if basename not in line:
            continue
        copy = re.fullmatch(r"\[\s*\d+s\] Installing (\S+) to (\S+)", line)
        if copy and PurePosixPath(copy[1]).name == basename:
            source = PurePosixPath(copy[1])
            destination = PurePosixPath(copy[2]) / basename
            need(current and not source.is_absolute(), "unbound Meson variant install")
            matches = [v for v, out in outputs.items()
                       if PurePosixPath(*PurePosixPath(out).parts[1:]) == current / source]
            need(len(matches) == 1, "unregistered Meson install variant")
            installed[destination] = matches[0]
        move = re.fullmatch(r"\[\s*\d+s\] \+ (?:\S*/)?mv (\S+) (\S+)", line)
        if move and PurePosixPath(move[1]) in installed:
            installed[PurePosixPath(move[2])] = installed.pop(PurePosixPath(move[1]))
    wanted = (*PurePosixPath(libdir).parts, debug[:-6])
    candidates = [v for path, v in installed.items() if path.parts[-len(wanted):] == wanted]
    need(len(candidates) == 1, "ambiguous packaged variant after Meson install and rename")
    return candidates[0]


def bound_arm_attributes(linked, deployed, expected_sha, readelf):
    """Called after deployment equivalence; pin the pre-strip input to its observed link."""
    from arm_gate import arm_attributes
    from elftools.elf.elffile import ELFFile
    from provenance import need, sha

    need(sha(linked) == expected_sha, "pre-strip ELF differs from observed link identity")
    def attributes(path):
        with path.open("rb") as stream:
            sections = [s for s in ELFFile(stream).iter_sections() if s.name == ".ARM.attributes"]
            need(len(sections) <= 1, "duplicate ARM attributes")
            return sections[0].data() if sections else None
    before, after = attributes(linked), attributes(deployed)
    need(before, "missing pre-strip ARM attributes")
    need(after is None or before == after, "deployed ARM attributes differ")
    return {"source": "pre-strip", "deployed": "REMOVED_BY_STRIP" if after is None else "IDENTICAL",
            "attributes": arm_attributes(linked, readelf)}


def meson_runpath_prover(worker, guest_tree, row, linked):
    """Bind removed components to one Meson link output, its argv and its build tree."""
    from native_link import take_option
    from provenance import need, read, sha

    def prove(components):
        tree = (worker / Path(guest_tree).relative_to("/")).resolve(strict=True)
        cwd = (worker / Path(row["cwd"]).relative_to("/")).resolve(strict=True)
        need(cwd.is_relative_to(tree) and (cwd / "meson-info/meson-info.json").is_file()
             and read(cwd / "meson-info/meson-info.json")["directories"]["build"] == row["cwd"],
             "link working directory is not the recorded Meson build tree")
        args = row["actual_argv"]
        targets, _ = take_option(args, "-o")
        need(len(targets) == 1, "missing unique Meson link output")
        native = Path(targets[0])
        output = (worker / native.relative_to("/") if native.is_absolute() else cwd / native).resolve(strict=True)
        need(output.is_relative_to(cwd) and output.relative_to(tree).as_posix() == row["output"]
             and row["exit"] == 0 and sha(output) == row["output_sha256"] == sha(linked),
             "Meson RUNPATH evidence belongs to a different output")
        operands, _ = take_option(args, "-rpath")
        need(components == [part for operand in operands for part in operand.split(":")],
             "removed RUNPATH differs from target link argv")
        result = []
        for component in components:
            need(component.startswith("$ORIGIN/") and "$" not in component[8:],
                 "unsupported RUNPATH component")
            suffix = Path(component[8:])
            need(not suffix.is_absolute() and component[8:], "invalid ORIGIN suffix")
            resolved = (output.parent / suffix).resolve()
            need(resolved.is_relative_to(cwd), "RUNPATH escapes Meson build tree")
            need(resolved.is_dir(), "RUNPATH directory missing")
            result.append({"component": component, "meson_directory": resolved.relative_to(cwd).as_posix()})
        return result
    return prove
