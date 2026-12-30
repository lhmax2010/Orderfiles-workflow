"""Offline Tizen RPM rehearsal and verifiable hook-file backup in a private root."""
import argparse
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from tempfile import mkdtemp

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "generic"))
from rpm_temp import GUEST_RPM_MACRO, guest_rpm_mount
from provenance import descriptor, need, read, sha, write

POLICY = "/etc/device-sec-policy"
NEVR = "%{NAME}-%{EPOCH}:%{VERSION}-%{RELEASE}"


def hook_path(root, name):
    guest = Path(name)
    need(guest.is_absolute() and ".." not in guest.parts, "invalid hook path")
    path = root / guest.relative_to("/")
    need(path.resolve() == path and path.is_file(), "hook file must be an existing regular file")
    return path


def backup(root, directory, extra):
    directory.mkdir()
    rows = {}
    for i, name in enumerate(dict.fromkeys([POLICY, *extra])):
        path = hook_path(root, name)
        dst = directory / str(i)
        before = sha(path)
        shutil.copy2(path, dst)
        info = path.stat()
        need(sha(dst) == before == sha(path), "hook backup changed during copy")
        rows[name] = {"saved": descriptor(dst), "mode": stat.S_IMODE(info.st_mode),
                      "uid": info.st_uid, "gid": info.st_gid}
    write(directory / "hooks.json", rows)
    return rows


def restore(root, rows):
    for name, row in rows.items():
        dest = root / Path(name).relative_to("/")
        need(dest.parent.resolve() == dest.parent and not dest.is_symlink(), "hook destination changed type")
        source = Path(row["saved"]["path"])
        need(sha(source) == row["saved"]["sha256"], "backup digest changed")
        tmp = dest.with_name(dest.name + ".orderfile-restore")
        with source.open("rb") as src, tmp.open("xb") as f:
            shutil.copyfileobj(src, f)
        os.chown(tmp, row["uid"], row["gid"])
        shutil.copystat(source, tmp)
        tmp.replace(dest)
        need(sha(dest) == row["saved"]["sha256"], "hook rollback digest differs")


def replacement_args(query, rpm, installed):
    new = query(["-qp", "--qf", NEVR, rpm]).strip()
    need(new == installed, "replacement requires exactly the installed NEVR")
    paths = query(["-qpl", rpm]).splitlines()
    need(paths and len(paths) == len(set(paths)), "RPM file inventory unavailable")
    owners = {}
    for path in paths:
        need(path.startswith("/") and ".." not in Path(path).parts, "invalid RPM file entry")
        owners[path] = query(["-qf", "--qf", NEVR + "\\n", path]).splitlines()
        need(owners[path] == [installed], "file does not have exactly the admitted owner: " + path)
    return ["--replacefiles"], owners


def offline_test(source, rpm, qemu, output, hooks):
    source, rpm, qemu = (p.resolve(strict=True) for p in (source, rpm, qemu))
    need(source != Path("/") and not output.resolve().is_relative_to(source),
         "an offline product root distinct from the host is required")
    output.mkdir(parents=True, exist_ok=False)
    root = output / "private-root"
    subprocess.run(["cp", "-a", "--reflink=auto", source, root], check=True)
    rows = backup(root, output / "hook-backup", hooks)
    # The device and host filesystems have no writable bind inside this transaction.
    cmd = ["bwrap", "--unshare-all", "--die-with-parent", "--bind", root, "/", "--dev", "/dev",
           "--proc", "/proc", "--tmpfs", "/tmp", "--ro-bind", qemu, "/tmp/qemu",
           "--ro-bind", rpm, "/tmp/input.rpm", *guest_rpm_mount(), "/tmp/qemu", "/usr/bin/rpm",
           *GUEST_RPM_MACRO, "--dbpath", "/var/lib/rpm",
           "-U", "--test", "/tmp/input.rpm"]
    try:
        with (output / "transaction.log").open("xb") as log:
            proc = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT)
        write(output / "rehearsal.json", {"exit": proc.returncode, "package": descriptor(rpm),
              "post_transaction": {name: sha(hook_path(root, name)) for name in rows}})
        need(proc.returncode == 0, "private RPM rehearsal failed")
    finally:
        restore(root, rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("root", "rpm", "qemu", "out"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--hook", action="append", default=[])
    args = parser.parse_args()
    offline_test(args.root, args.rpm, args.qemu, args.out, args.hook)
