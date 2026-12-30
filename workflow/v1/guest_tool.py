"""Run admitted compiler and linker probes directly through the site emulator."""

from pathlib import Path
import subprocess

from admission import guest_file
from identity import ELF
from native_map import approved_emulator
from provenance import descriptor, need, sha


def run_guest_tool(worker, site, argv, *, cwd="/", mounts=(), env=None, checksum=None, sandbox_args=None):
    executable = Path(argv[0])
    need(executable.is_absolute() and ".." not in executable.parts, "invalid guest tool path")
    binary = guest_file(worker, executable)
    actual = sha(binary)
    need(checksum is None or actual == checksum, "guest compiler or linker SHA256 differs")
    elf = ELF(binary)
    try:
        emulator = approved_emulator(site, elf.machine)
    finally:
        elf.data.close()
    pin = descriptor(emulator)
    destination = "/tmp/orderfile-guest-qemu"
    variables = [arg for key, value in sorted((env or {}).items()) for arg in ("--setenv", key, str(value))]
    options = ["--ro-bind", str(emulator), destination, *variables]
    execution = [destination, *argv]
    capture = {"check": True, "text": True, "stdout": subprocess.PIPE, "stderr": subprocess.STDOUT, "timeout": 120}
    if sandbox_args is None:
        result = subprocess.run(
            ["bwrap", "--unshare-all", "--die-with-parent", "--ro-bind", worker, "/", "--dev", "/dev",
             "--proc", "/proc", "--tmpfs", "/tmp", *mounts, *options, "--chdir", str(cwd), *execution], **capture)
    else:
        from rootfs import sandbox
        result = sandbox([*sandbox_args, *mounts, "--ro-bind", str(binary), str(executable), *options],
                         execution, **capture)
    need(sha(emulator) == pin["sha256"] and sha(binary) == actual, "guest probe tool changed")
    return result.stdout, {"qemu": pin, "guest": {"path": str(executable), "sha256": actual}}
