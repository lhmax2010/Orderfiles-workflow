"""Attest product tool bytes and actual compiler/ELF capabilities in the GBS worker."""
from datetime import datetime, timezone
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from admission import guest_file
from provenance import need, read, sha


def elf_compile_epoch(path):
    stamped = set(re.findall(
        rb"(?<![A-Za-z])(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
        rb"[ 0-3][0-9] [0-9]{4} [0-2][0-9]:[0-5][0-9]:[0-5][0-9](?=\x00)",
        Path(path).read_bytes(),
    ))
    need(len(stamped) == 1, "ELF lacks a unique compilation timestamp")
    return int(datetime.strptime(stamped.pop().decode(), "%b %d %Y %H:%M:%S")
               .replace(tzinfo=timezone.utc).timestamp())


def tool_version(text):
    match = re.search(r"(?:clang version |LLD |LLVM version |gcc[^\n]*?\) |version )(\d+(?:\.\d+){1,3})", text, re.I)
    need(match, "unrecognized compiler or linker version")
    return match[1]


def inspect_tools(worker, site, profile, selected, evidence):
    from guest_tool import run_guest_tool
    from elftools.elf.elffile import ELFFile
    records = [read(p) for p in (evidence/"compile").glob("*/record.json")]
    need(records, "missing observed compiler commands")
    compilers = {}
    for row in records:
        ref = row["compiler"]
        need(sha(guest_file(worker,ref["path"])) == ref["sha256"], "observed compiler bytes differ")
        compilers[ref["path"]] = ref["sha256"]
    cc = site["guest_compilers"]["cc"]
    need(cc["sha256"] in compilers.values(), "observed product compiler differs from site")
    lld = site["guest_lld"]
    compiler, compiler_execution = run_guest_tool(worker, site, [cc["path"], "--version"], checksum=cc["sha256"])
    linker, linker_execution = run_guest_tool(worker, site, [lld["path"], "--version"], checksum=lld["sha256"])
    need("LLD" in linker,"LINKER_NOT_LLD")
    from native_link import require_no_icf
    archs = set()
    for row in selected.values():
        require_no_icf(row["argv"])
        with guest_file(worker,row["elf"]["path"]).open("rb") as stream:
            elf = ELFFile(stream)
            archs.add((elf.header["e_machine"],elf.elfclass,elf.little_endian))
    known = {"armv7l":("EM_ARM",32,True),"aarch64":("EM_AARCH64",64,True)}
    need(archs == {known[profile["architecture"]]}, "observed ELF architecture differs")
    from bootstrap import verify_linker
    for row in selected.values():
        verify_linker(worker,lld,row["linker"])
    with TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path/"probe.c").write_text("int probe(void) { return 1; }\n")
        try:
            run_guest_tool(worker, site, [cc["path"], "-Werror", "-finstrument-function-entry-bare",
                                          "-c", "/tmp/probe.c", "-o", "/tmp/probe.o"],
                           mounts=("--bind", tmp, "/tmp"), checksum=cc["sha256"])
            with (path/"probe.o").open("rb") as stream:
                sym = ELFFile(stream).get_section_by_name(".symtab")
                entry = any(s.name=="__cyg_profile_func_enter_bare" and s["st_shndx"]=="SHN_UNDEF" for s in sym.iter_symbols())
        except subprocess.CalledProcessError:
            entry = False
    return {"compiler":tool_version(compiler),"compiler_family":"clang" if "clang version" in compiler.lower() else "other",
            "compiler_sha256":cc["sha256"],"linker":tool_version(linker),"linker_family":"LLD",
            "linker_sha256":lld["sha256"],"entry_bare":entry,"architecture":profile["architecture"],
            "compile_commands":len(records),"icf":False,"compilers":compilers,
            "compiler_execution":compiler_execution,"linker_execution":linker_execution}


def route_reasons(observed, site):
    common = []
    if observed["linker_family"] != "LLD":
        common.append("LINKER_NOT_LLD")
    if observed["linker"] != site["guest_lld"]["version"] or observed["linker"] != site["tools"]["lld"]["version"]:
        common.append("PRODUCT_LINKER_VERSION_MISMATCH")
    if observed["compiler"] != site["guest_compilers"]["cc"]["version"]:
        common.append("PRODUCT_COMPILER_VERSION_MISMATCH")
    if observed["architecture"] != site["architecture"]:
        common.append("ARCHITECTURE_MISMATCH")
    entry, temporal = list(common), list(common)
    if not observed["entry_bare"]:
        entry.append("MISSING_ENTRY_BARE")
    if observed["compiler_family"] != "clang":
        temporal.append("COMPILER_NOT_CLANG")
    for group, key in ((site["tools"].get("llvm_profdata",{}),"PROFDATA"),(site.get("compiler_rt",{}),"COMPILER_RT"),
                       (site["tools"].get("clang",{}),"CLANG")):
        if group.get("version") != observed["compiler"]:
            temporal.append(key+"_VERSION_MISMATCH")
    return {"entry": entry, "temporal": temporal}


def cmake_commands(worker, source_tree):
    """Recover CMake Makefile generator compiler recipes for existing objects."""
    import shlex

    commands = []
    for recipe in source_tree.rglob("CMakeFiles/*/build.make"):
        flags = recipe.with_name("flags.make")
        if not flags.is_file():
            continue
        variables = {}
        for line in flags.read_text().splitlines():
            match = re.fullmatch(r"((?:C|CXX)_(?:FLAGS|DEFINES|INCLUDES))\s*=\s*(.*)", line)
            if match:
                variables[match[1]] = match[2]
        for line in recipe.read_text().splitlines():
            if not line.startswith("\t") or " -c " not in line or " -o " not in line:
                continue
            line = re.sub(r"\$\(([A-Z_]+)\)", lambda hit: variables.get(hit[1], hit[0]), line.strip())
            need("$(" not in line and "${" not in line, "opaque ordinary CMake recipe")
            args = shlex.split(line)
            directory = recipe.parents[2]
            if args[0] == "cd":
                need(len(args) > 3 and args[2] == "&&" and Path(args[1]).is_absolute(), "unknown CMake command prefix")
                directory = guest_file(worker, args[1])
                args = args[3:]
            target = (directory / args[args.index("-o") + 1]).resolve()
            need(target.is_relative_to(source_tree.resolve()), "ordinary CMake object escapes build tree")
            if target.suffix == ".o" and target.is_file():
                commands.append(args)
    return commands


def ordinary_compilers(worker, site, source_tree, log):
    """Check the ordinary build's compiler commands before putting aliases on PATH."""
    from guest_tool import run_guest_tool
    import shlex
    if site.get("source_date_epoch"):
        rows = pinned_compile_records(worker, site, "clock")
        commands = [r["argv"] for r in rows]
        need(not any(r["instrumented"] for r in rows) and
             not any(a.startswith(("-flto", "-fthinlto", "@")) for cmd in commands for a in cmd),
             "ordinary compile is instrumented or opaque")
        return {"compilers": {r["compiler"]["path"]: r["compiler"]["sha256"] for r in rows},
                "compile_commands": len(commands), "lto": False, "source_date_epoch": site["source_date_epoch"]}
    commands = []
    for db in source_tree.rglob("compile_commands.json"):
        commands.extend(r.get("arguments") or shlex.split(r["command"]) for r in read(db))
    if not commands and next(source_tree.rglob("CMakeCache.txt"), None):
        commands = cmake_commands(worker, source_tree)
    if not commands:
        for line in log.splitlines():
            if " -c " in line and " -o " in line:
                words = shlex.split(re.sub(r"^(?:\[\s*\d+s\] )?(?:\[\d+/\d+\] )?(?:\+ )?", "", line))
                commands.append(words)
    need(commands, "ORDINARY_COMPILER_EVIDENCE_MISSING")
    approved = {v["sha256"] for v in site["guest_compilers"].values()}
    observed = {}
    for exe in sorted({cmd[0] for cmd in commands}):
        output, _ = run_guest_tool(worker, site, ["/bin/sh", "-c", 'command -v "$1"', "sh", exe])
        path = output.strip()
        digest = sha(guest_file(worker,path))
        need(digest in approved,"ORDINARY_COMPILER_IDENTITY_MISMATCH " + exe)
        observed[exe] = digest
    lto = any(any(a.startswith(("-flto","-fthinlto","@")) for a in cmd) for cmd in commands)
    need(not lto, "LTO_OR_OPAQUE_COMPILE_COMMAND")
    return {"compilers":observed,"compile_commands":len(commands),"lto":lto}


def pinned_compile_records(worker, site, stage):
    from injection import EVIDENCE, GUEST

    config = read(guest_file(worker, str(GUEST / "link.json")))
    clock = site["source_date_epoch"]
    need(config["stage"] == stage and config["source_date_epoch"] == clock, "pinned compiler configuration differs")
    records = [read(path) for path in guest_file(worker, str(EVIDENCE)).glob("compile/*/record.json")]
    approved = {v["sha256"] for v in site["guest_compilers"].values()}
    need(records and all(r["source_date_epoch"] == clock["epoch"]
                         and r["compiler"]["sha256"] in approved
                         and sha(guest_file(worker, r["compiler"]["path"])) == r["compiler"]["sha256"]
                         for r in records), "missing or mismatched compiler epoch evidence")
    return records
