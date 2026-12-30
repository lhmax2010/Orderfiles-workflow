"""Prepare external workload binaries in a private guest, once per Baseline."""
from pathlib import Path
import os
import re
import shlex
import subprocess
from tempfile import TemporaryDirectory

from admission import guest_file
from build import extract_rpm
from guest_tool import run_guest_tool
from rpm_temp import rpm_args
from provenance import artifact, descriptor, need, sha, write
from rootfs import sandbox, union_args


SHELLS = {"sh", "bash", "dash", "ash", "ksh", "zsh"}
UTILITIES = {"mkdir", "cp", "glib-compile-schemas"}


def standard_program(name, names):
    tool = Path(name)
    return tool.name in names and str(tool) in {tool.name, "/bin/" + tool.name, "/usr/bin/" + tool.name}


def workload_argv(argv):
    need(argv, "empty guest workload command")
    if standard_program(argv[0], {"env"}):
        argv = argv[2:] if argv[1:2] == ["--"] else argv[1:]
        need(argv and not argv[0].startswith("-") and "=" not in argv[0],
             "guest env requires an explicit program without environment changes")
    return argv


def compiler_command(compiler_ids, argv):
    argv = workload_argv(argv)
    names = set(compiler_ids) | {"cc", "c++", "clang", "clang++", "gcc", "g++"}
    if argv[0] in compiler_ids:
        return argv, []
    need(Path(argv[0]).name not in names, "workload compiler is outside the approved tool inventory")
    shell = standard_program(argv[0], SHELLS)
    need(shell or standard_program(argv[0], UTILITIES), "guest workload program is outside the allowlist")
    if shell:
        need(len(argv) == 3 and argv[1] in {"-c", "-ec"}, "workload compiler shell recipe cannot be proved")
        script = argv[2]
        match = re.fullmatch(r"([^$`&;|<>]+?)\s*\$\((pkg-config [A-Za-z0-9_. -]+)\)", script)
        command = shlex.split(match[1]) if match else []
        if command and command[0] in compiler_ids:
            return command, shlex.split(match[2])
        # A shell can hide arbitrary tool execution behind expansion, a script or a wrapper.
        # The bundled schema preparation has only these literal utility calls and glob operands.
        commands = (part.strip() for part in script.split("&&"))
        utility = re.compile(r"(?:mkdir|cp|glib-compile-schemas)(?:[ \t]+[A-Za-z0-9_./*+-]+)+")
        need(all(utility.fullmatch(part) for part in commands),
             "workload compiler shell recipe cannot be proved")
    return None


def compile_workload(worker, site, sandbox_args, recipe, compiler_ids):
    argv, flags = recipe
    pin = compiler_ids[argv[0]]
    driver = argv[0] if Path(argv[0]).is_absolute() else "/usr/bin/" + argv[0]
    tools = {item["sha256"] for item in site["guest_compilers"].values()} | {site["guest_lld"]["sha256"]}
    with TemporaryDirectory() as tmp:
        options = {"sandbox_args": sandbox_args, "mounts": ("--bind", tmp, "/tmp")}
        if flags:
            output, _ = run_guest_tool(worker, site, ["/usr/bin/pkg-config", *flags[1:]], **options)
            argv = [*argv, *shlex.split(output)]
        recipe, provenance = run_guest_tool(worker, site, [driver, *argv[1:], "-###"], checksum=pin, **options)
        stages = [shlex.split(line) for line in recipe.splitlines() if line.lstrip().startswith('"')]
        need(stages, "guest workload compiler did not emit a native command plan")
        # Use the driver's compiler and linker argv with the same private SDK and temporary object directory.
        executed = []
        for stage in stages:
            binary = Path(stage[0])
            need(binary.is_absolute(), "guest workload compiler requested a relative tool")
            checksum = sha(guest_file(worker, binary))
            need(checksum in tools, "guest workload compiler requested an unapproved tool")
            _, evidence = run_guest_tool(worker, site, stage, checksum=checksum, **options)
            executed.append(evidence)
    return {"driver": provenance, "commands": executed}


def prepare(profile, site, baseline, out):
    recipe = profile.get("workload_setup")
    if not recipe:
        return {}
    worker = Path(baseline["worker"])
    headers = out / "workload-sdk"
    headers.mkdir()
    # A matching product devel RPM may supply headers absent from the build worker.
    for rpm in sorted((out / "GBS-ROOT/local/repos").glob("*/*/RPMS/*.rpm")):
        name = subprocess.check_output(rpm_args("-qp", "--qf", "%{NAME}", rpm), text=True)
        if name in recipe["packages"] or name.endswith("-devel") or name in baseline["rpms"]:
            extract_rpm(rpm, headers)
    tools = out / "workload"
    tools.mkdir()
    args = ["--unshare-all", "--die-with-parent", *union_args(worker, headers, {"dev", "proc", "tmp", "sys", "run"}),
            "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", "/run",
            "--bind", str(tools), "/of-tools", "--chdir", "/of-tools"]
    for item in recipe["inputs"]:
        args += ["--ro-bind", str(artifact(Path(site["assets"]), item)), "/of-source/" + Path(item["path"]).name]
    compiler_ids = {name: item["sha256"] for item in site["guest_compilers"].values()
                    for name in [item["path"], Path(item["path"]).name, *item.get("names", [])]}
    executions = []
    for argv in recipe["commands"]:
        compiler = compiler_command(compiler_ids, argv)
        if compiler is None:
            sandbox(args, workload_argv(argv), check=True, timeout=120)
        else:
            executions.append(compile_workload(worker, site, args, compiler, compiler_ids))
    if executions:
        write(out/"workload-compiler-executions.json", executions)
    files = {str(p.relative_to(tools)): descriptor(p) for p in tools.rglob("*") if p.is_file()}
    need(files and all(not p.is_symlink() for p in tools.rglob("*")), "workload setup produced no sealed files")
    return files
