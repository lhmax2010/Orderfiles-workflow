"""Package byte-identical worker entry recorders into a private helper RPM."""

from pathlib import Path
import os
import re
import subprocess
from tempfile import TemporaryDirectory

from rpm_temp import rpm_args
from provenance import artifact, descriptor, need, read, sha, write

PAYLOAD = "usr/lib/liborderfile-entry.so"


def unpack(rpm, folder):
    folder.mkdir()
    archive = subprocess.check_output(["rpm2cpio", rpm])
    subprocess.run(["bwrap", "--unshare-all", "--die-with-parent", "--ro-bind", "/", "/",
                    "--bind", folder, folder, "--chdir", folder,
                    "cpio", "-idmu", "--quiet", "--no-absolute-filenames"], input=archive, check=True)


def build_helper(workspace, recorders, *, architecture, release, previous=None):
    need(architecture in ("armv7l", "aarch64") and type(release) is int and release > 0,
         "invalid entry helper RPM architecture or release")
    workers = {name: descriptor(artifact(workspace, ref)) for name, ref in recorders.items()}
    hashes = {row["sha256"] for row in workers.values()}
    need(len(hashes) == 1, "entry recorder bytes differ across the workers")
    digest, = hashes
    if previous:
        need(artifact(workspace, previous["rpm"]).is_file()
             and re.fullmatch("[0-9a-f]{64}", previous["recorder_sha256"])
             and previous["recorder_sha256"] != digest, "prior recorder digest is absent or unchanged")
    stem = f"orderfile-entry-runtime-1-{release}"
    dest = workspace / f"{stem}.{architecture}.rpm"
    with TemporaryDirectory(dir=workspace) as directory:
        top = Path(directory)
        # Use an unambiguous RPM macro for the staged source, independent of shell cwd.
        staged = top / "liborderfile-entry.so"
        first = workers[min(workers)]
        staged.write_bytes(artifact(workspace, first).read_bytes())
        spec = top / "entry-runtime.spec"
        spec.write_text(f"""Name: orderfile-entry-runtime
Version: 1
Release: {release}
Summary: Private entry recorder for device collection
License: MIT
AutoReqProv: no
Provides: liborderfile-entry.so
%global debug_package %{{nil}}
%global __os_install_post %{{nil}}
%global _build_id_links none

%description
Recorder from a verified Entry worker.

%install
install -D -m 0755 "%{{_topdir}}/liborderfile-entry.so" "%{{buildroot}}/{PAYLOAD}"

%files
/{PAYLOAD}
""")
        if not dest.exists():
            subprocess.run(rpm_args("-bb", "--target", architecture, "--define", f"_topdir {top}", spec, tool="rpmbuild"),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True)
            built, = (top / "RPMS").rglob("*.rpm")
            need(built.name == dest.name, "entry helper architecture differs")
            try:
                os.link(built, dest)
            except FileExistsError:
                pass
        payload = top / "payload"
        unpack(dest, payload)
        path = payload / PAYLOAD
        need(path.is_file() and not path.is_symlink() and sha(path) == digest, "entry helper payload changed")
        if previous:
            prior = top / "prior"
            unpack(artifact(workspace, previous["rpm"]), prior)
            need(sha(prior / PAYLOAD) == previous["recorder_sha256"], "prior recorder payload receipt differs")
    receipt = {"rpm": descriptor(dest), "recorder_sha256": digest, "workers": workers, "previous": previous}
    path = workspace / (stem + ".receipt.json")
    if path.is_file():
        need(read(path) == receipt, "existing entry helper receipt differs")
    else:
        write(path, receipt)
    return receipt
