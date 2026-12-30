"""Select a private writable host RPM work directory before invoking RPM tools."""
import os
from pathlib import Path
from tempfile import TemporaryFile


def scratch():
    configured = os.environ.get("ORDERFILE_RPM_TMPDIR")
    if configured is None:
        base = os.environ.get("ORDERFILE_SCRATCH")
        if not base:
            raise ValueError("set ORDERFILE_RPM_TMPDIR or ORDERFILE_SCRATCH for RPM")
        configured = str(Path(base) / "rpm-tmp")
    folder = Path(configured).resolve()
    if not Path(configured).is_absolute():
        raise ValueError(f"RPM temporary directory must be absolute: {configured}")
    if "%" in str(folder) or any(char.isspace() for char in str(folder)):
        raise ValueError(f"RPM temporary directory cannot contain whitespace or %: {folder}")
    try:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        with TemporaryFile(dir=folder):
            pass
    except OSError as error:
        raise ValueError(f"RPM temporary directory {folder} is not writable: {error.strerror}") from error
    return folder


def rpm_args(*args, tool="rpm"):
    directory = str(scratch())
    return ["env", "TMPDIR=" + directory, tool, "--define", "_tmppath " + directory, *args]


GUEST_RPM_DIR = "/tmp/orderfile-rpm"
GUEST_RPM_MACRO = ("--define", "_tmppath " + GUEST_RPM_DIR)


def guest_rpm_mount():
    return ("--bind", str(scratch()), GUEST_RPM_DIR, "--setenv", "TMPDIR", GUEST_RPM_DIR)
