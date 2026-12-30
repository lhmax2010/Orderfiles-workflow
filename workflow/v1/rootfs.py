"""Create an isolated, read-only merged root without writing into either input tree."""
from pathlib import Path
import os
import subprocess
from tempfile import TemporaryFile


def union_args(base, overlay, reserved):
    def bind(lower, upper, dest):
        override = upper.is_symlink() or upper.exists()
        path = upper if override else lower
        if path.is_symlink():
            return ["--symlink", str(path.readlink()), str(dest)]
        if not override or not lower.is_dir() or not upper.is_dir() or lower.is_symlink():
            return ["--ro-bind", str(path), str(dest)]
        result = ["--dir", str(dest)]
        for name in sorted({p.name for p in lower.iterdir()} | {p.name for p in upper.iterdir()}):
            result.extend(bind(lower / name, upper / name, dest / name))
        return result

    args = []
    for name in sorted(({p.name for p in base.iterdir()} | {p.name for p in overlay.iterdir()}) - reserved):
        args.extend(bind(base / name, overlay / name, Path("/") / name))
    return args


def sandbox(args, command, **kwargs):
    # Large multimedia packages can exceed the kernel's total argv limit.
    with TemporaryFile() as stream:
        for arg in args:
            stream.write(os.fsencode(arg) + b"\0")
        stream.seek(0)
        return subprocess.run(["bwrap", "--args", str(stream.fileno()), "--", *command],
                              pass_fds=(stream.fileno(),), **kwargs)
