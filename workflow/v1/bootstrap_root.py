"""Resolve the target RPM closure using the product RPM implementation in a private namespace."""
from pathlib import Path
import os
import pwd
from contextlib import contextmanager, ExitStack
import re
import shutil
import subprocess
from tempfile import mkdtemp
from admission import guest_file, tool
from bootstrap import guest
from rpm_temp import GUEST_RPM_MACRO, guest_rpm_mount, rpm_args
from provenance import artifact, descriptor, need, read, sha, write, parse_json


def prove_payload(profile, site, targets, root):
    records = {}
    for rpm in targets.values():
        lines = subprocess.check_output(rpm_args("-qp", "--dump", rpm), text=True).splitlines()
        for line in lines:
            row = line.split()
            if len(row) == 11 and re.fullmatch("[0-9a-f]{64}", row[3]) and int(row[4], 8) & 0o170000 == 0o100000:
                need(row[0] not in records or records[row[0]] == row[3],
                     "conflicting target payload at " + row[0])
                records[row[0]] = row[3]
    for t in profile["targets"]:
        name = "/" + t.get("install_path",site["libdir"] + "/" + t["soname"])
        path = guest_file(root, name)
        regular = "/" + str(path.relative_to(root))
        member = regular + (".extension-kdbus" if t["installed_variant"] == "kdbus" else "")
        need(member in records and records[member] == sha(path), "INSTALLED_PAYLOAD_MISMATCH " + name)


def mapped_bwrap(arguments, output, map_file):
    """Let bwrap create its own user namespace, then delegate only the caller's assigned IDs."""
    if os.geteuid() == 0:
        shutil.copyfile("/proc/self/gid_map", map_file)
        return subprocess.call(["bwrap", *arguments], stdout=output, stderr=subprocess.STDOUT)
    account = pwd.getpwuid(os.getuid()).pw_name
    maps = {}
    for kind, own in (("uid", os.getuid()), ("gid", os.getgid())):
        delegated = subprocess.check_output(["getsubids", *(["-g"] if kind == "gid" else []), account], text=True)
        mapping = ["0", str(own), "1"]
        inside = 1
        for line in delegated.splitlines():
            _, owner, start, size = line.split()
            need(owner == account and int(size) > 0, "invalid subordinate ID allocation")
            mapping.extend((str(inside), start, size))
            inside += int(size)
        need(inside > 1, "PRIVATE_ROOT_SUBORDINATE_ID_MAPPING_UNAVAILABLE")
        maps[kind] = mapping
    with ExitStack() as stack:
        def pipe():
            r, w = os.pipe()
            return stack.enter_context(os.fdopen(r, "rb")), stack.enter_context(os.fdopen(w, "wb", buffering=0))
        info, info_out = pipe()
        gate, proceed = pipe()
        cmd = ["bwrap", "--unshare-user", "--uid", "0", "--gid", "0", "--info-fd", str(info_out.fileno()),
               "--userns-block-fd", str(gate.fileno()), *arguments]
        with subprocess.Popen(cmd, pass_fds=(info_out.fileno(), gate.fileno()),
                              stdout=output, stderr=subprocess.STDOUT) as process:
            info_out.close()
            gate.close()
            try:
                pid = int(parse_json(info.read())["child-pid"])
                for kind, mapping in maps.items():
                    subprocess.run(["new"+kind+"map",str(pid),*mapping], check=True, stdout=output, stderr=output)
                shutil.copyfile(f"/proc/{pid}/gid_map", map_file)
                proceed.write(b"1")
                return process.wait()
            finally:
                if process.poll() is None:
                    process.kill()
                proceed.close()


def script_results(text):
    """Match the guest RPM's external script dispatches to their actual wait statuses."""
    from collections import Counter
    dispatched = re.findall(r"^D: (%[^:]+): execv\([^\n]+\) pid (\d+)$", text, re.M)
    waited = re.findall(r"^D: (%[^:]+): waitpid\((\d+)\) rc (\d+) status ([0-9a-fA-F]+)$", text, re.M)
    complete = Counter(dispatched) == Counter((script,pid) for script,pid,rc,_ in waited if pid == rc)
    results = [{"script":script,"exit":os.waitstatus_to_exitcode(int(status,16))}
               for script,_,_,status in waited]
    return results, complete


def binfmt_entry(executable, directory=Path("/proc/sys/fs/binfmt_misc")):
    with executable.open("rb") as stream:
        header = stream.read(256)
    matches = []
    for entry in directory.glob("*"):
        if entry.name in ("status", "register"):
            continue
        lines = entry.read_text().splitlines()
        if not lines or lines[0] != "enabled":
            continue
        fields = dict(line.split(" ", 1) for line in lines[1:] if " " in line)
        if "magic" not in fields:
            continue
        magic = bytes.fromhex(fields["magic"])
        mask = bytes.fromhex(fields.get("mask", "ff" * len(magic)))
        start = int(fields["offset"])
        section = header[start:start + len(magic)]
        if len(section) == len(mask) == len(magic) and all(
                (a & m) == (b & m) for a, b, m in zip(section, magic, mask)):
            matches.append((fields["interpreter"], fields.get("flags:", "")))
    need(len(matches) <= 1, "ambiguous guest binfmt registrations")
    return matches[0] if matches else None


def remove_placeholder(path, identity):
    """The filesystem RPM may set the private parent directory to 0555."""
    info = path.lstat()
    need((info.st_dev, info.st_ino) == identity and info.st_size == 0,
         "script mount placeholder changed during installation")
    try:
        path.unlink()
    except PermissionError:
        with ExitStack() as restore:
            parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            restore.callback(os.close, parent)
            mode = os.fstat(parent).st_mode & 0o7777
            os.fchmod(parent, mode | 0o300)
            restore.callback(os.fchmod, parent, mode)
            os.unlink(path.name, dir_fd=parent)


@contextmanager
def script_mounts(worker, root, qemu, packages, selected, receipt):
    """Supply a path-based GBS interpreter only during the RPM scriptlets' chroot."""
    args = ["--dev", "/tmp/root/dev", "--proc", "/tmp/root/proc"]
    entry = binfmt_entry(guest_file(worker, "/usr/bin/rpm"))
    evidence = {"registration": entry}
    with ExitStack() as cleanup:
        if entry and "F" not in entry[1]:
            interpreter, flags = entry
            need(flags == "P" and re.fullmatch(r"/usr/bin/qemu-[A-Za-z0-9_]+-binfmt", interpreter),
                 "unsupported path-based guest binfmt registration")
            launcher = guest_file(worker, interpreter)
            owner = guest(worker, ["/usr/bin/rpm", "-qf", "/" + str(launcher.relative_to(worker)),
                                   "--qf", "%{NAME}"]).strip()
            need(owner in packages, "guest binfmt owner missing from frozen inventory")
            listing = subprocess.check_output(rpm_args("-qp", "--dump", packages[owner]), text=True)
            expected = [r.split()[3] for r in listing.splitlines()
                        if r.split()[0] == "/" + str(launcher.relative_to(worker))]
            need(expected == [sha(launcher)], "guest binfmt launcher differs from frozen RPM")
            helpers = {interpreter: launcher, interpreter.removesuffix("-binfmt"): Path(qemu)}
            payload = subprocess.check_output(rpm_args("-qpl", *(packages[k] for k in sorted(selected))), text=True)
            need(not helpers.keys() & set(payload.splitlines()), "script interpreter shadows a product file")
            evidence["helpers"] = {dest: sha(src) for dest, src in helpers.items()}
            for dest, src in helpers.items():
                placeholder = root / dest.lstrip("/")
                placeholder.parent.mkdir(exist_ok=True, parents=True)
                placeholder.touch(exist_ok=False)
                info = placeholder.stat()
                cleanup.callback(remove_placeholder, placeholder, (info.st_dev, info.st_ino))
                args.extend(["--ro-bind", src, "/tmp/root" + dest])
        write(receipt, evidence)
        yield args


def install_transaction(worker, rpm, selected, mounts, log):
    # Retain subordinate mappings for real RPM owners, including mail and service groups.
    # A nested --unshare-all would discard them by creating a second user namespace.
    if os.geteuid() != 0:
        missing = [name for name in ("getsubids", "newuidmap", "newgidmap") if not shutil.which(name)]
        if missing:
            write(log.parent/"transaction.json", {"status":"BLOCKED", "rpm_transactions":0, "missing":missing})
            raise ValueError("PRIVATE_ROOT_SUBORDINATE_ID_MAPPING_UNAVAILABLE")
    namespace = ["--unshare-pid", "--unshare-ipc", "--unshare-net", "--unshare-uts",
                 "--die-with-parent", "--new-session", "--ro-bind", worker, "/", "--dev", "/dev",
                 "--proc", "/proc", "--tmpfs", "/tmp", "--cap-drop", "ALL"]
    caps = ("CAP_SYS_CHROOT", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_CHOWN",
            "CAP_SETUID", "CAP_SETGID", "CAP_FSETID", "CAP_SETFCAP")
    for cap in caps:
        namespace += ["--cap-add", cap]
    with log.open("xb") as output:
        exit_code = mapped_bwrap([*namespace, *mounts, *guest_rpm_mount(), *rpm, *GUEST_RPM_MACRO, "--root", "/tmp/root", "--dbpath",
                                  "/var/lib/rpm", "-vv", "-U", *selected], output, log.parent/"gid_map")
    text = log.read_text(errors="replace")
    script_error = bool(re.search(r"scriptlet.*(?:failed|exit status [1-9])", text, re.I))
    scripts, complete = script_results(text)
    write(log.parent/"transaction.json", {"launcher_exit":exit_code, "script_error":script_error,
                                          "script_exit_evidence_complete":complete, "scripts":scripts, "log":descriptor(log)})
    need(exit_code == 0 and not script_error and complete and all(s["exit"] == 0 for s in scripts),
         "PRIVATE_ROOT_RPM_TRANSACTION_FAILED")


def verify_groups(root, packages, map_file):
    """Compare non-root regular-file and directory groups with real kernel ownership."""
    ranges = [tuple(map(int, line.split())) for line in map_file.read_text().splitlines()]
    groups = {}
    for line in guest_file(root, "/etc/group").read_text().splitlines():
        fields = line.split(":")
        if len(fields) == 4 and fields[2].isdigit():
            groups[fields[0]] = int(fields[2])
    checked = {}
    fmt = "[%{FILEGROUPNAME}|%{FILEMODES}|%{FILEFLAGS}|%{FILENAMES}\\n]"
    for name, rpm in packages.items():
        rows = subprocess.check_output(rpm_args("-qp", "--qf", fmt, rpm), text=True)
        for row in rows.splitlines():
            group, mode, flags, filename = row.split("|", 3)
            if group == "root" or int(flags) & 64 or int(mode) & 0o170000 not in (0o100000, 0o040000):
                continue
            need(group in groups, "unresolved product RPM group: " + group)
            gid = groups[group]
            mapped = [outside + gid - inside for inside, outside, size in ranges if inside <= gid < inside + size]
            path = Path(filename)
            actual = guest_file(root, path.parent) / path.name
            need(len(mapped) == 1 and actual.lstat().st_gid == mapped[0], "installed RPM group differs: " + filename)
            checked[name] = checked.get(name, 0) + 1
    return checked


def required_closure(targets, requirements, providers):
    """Collect forced dependencies before judging remaining alternative providers."""
    selected = set(targets)
    pending = list(sorted(selected))
    choices = {}
    while pending:
        for req in requirements(pending.pop()):
            if req.startswith("rpmlib("):
                continue
            if req not in choices:
                choices[req] = providers(req)
            candidates = choices[req]
            if len(candidates) == 1 and not candidates & selected:
                provider, = candidates
                selected.add(provider)
                pending.append(provider)
    for req, candidates in choices.items():
        need(bool(candidates & selected), "runtime requirement unresolved or ambiguous: "
             + req + " (" + ", ".join(sorted(candidates)) + ")")
    return selected


def installed_root(worker, targets, profile, site, lock, out):
    if site.get("image_root"):
        root = Path(site["image_root"]).resolve(strict=True)
        from bootstrap import RPM_ID
        database = guest_file(root, "/var/lib/rpm")
        need(database.is_dir(), "image root lacks product RPM database")
        query = guest(worker, ["/usr/bin/rpm", "--dbpath", "/tmp/image-db", "-qa", "--qf", RPM_ID],
                      ["--ro-bind", database, "/tmp/image-db"])
        identities = set(query.splitlines())
        for path in targets.values():
            key = subprocess.check_output(rpm_args("-qp", "--qf", RPM_ID, path), text=True).strip()
            # Separate rebuilds can have different RPM signatures. Bind the installed NEVRA
            # and the actual library bytes to the ordinary build.
            nevra = key.rsplit("|", 1)[0]
            need(sum(row.rsplit("|", 1)[0] == nevra for row in identities) == 1,
                 "target package NEVRA missing from image database")
        prove_payload(profile, site, targets, root)
        return root
    qemu = tool(site, "qemu")
    attempt = Path(mkdtemp(dir=out, prefix="install-"))
    catalog, root = attempt/"catalog", attempt/"root"
    catalog.mkdir()
    root.mkdir()
    frozen = read(lock)
    files = [artifact(lock.parent, row) for row in [*frozen["packages"].values(),*frozen.get("extra",{}).values()]]
    # Local build outputs can supply sibling subpackages required at runtime.
    files += list(next(iter(targets.values())).parent.glob("*.rpm"))
    by_name, source_rpms, binds = {}, {}, []
    for i, path in enumerate(files):
        key = subprocess.check_output(rpm_args("-qp","--qf","%{NAME}",path),text=True)
        if key in by_name:
            need(path.parent == next(iter(targets.values())).parent, "duplicate frozen RPM name")
        source_rpms[key] = path
        by_name[key] = "/tmp/rpms/" + str(i) + ".rpm"
        binds += ["--ro-bind",str(path),by_name[key]]
    mounts = ["--dir","/tmp/rpms", *binds,
               "--bind",str(catalog),"/tmp/catalog","--bind",str(root),"/tmp/root",
               "--ro-bind",qemu,"/tmp/qemu"]
    private = ["--cap-add", "CAP_SYS_CHROOT", "--uid", "0", "--gid", "0", *mounts]
    rpm = ["/tmp/qemu","/usr/bin/rpm"]
    def query(*args):
        return guest(worker,[*rpm,"--root","/tmp/catalog","--dbpath","/var/lib/rpm",*args],private).splitlines()
    query("--initdb")
    query("-i","--justdb","--nodeps","--noscripts","--notriggers",*by_name.values())
    def providers(req):
        capability = re.split(r"\s+[<>=]+\s+", req, maxsplit=1)[0]
        try:
            return set(query("-q","--whatprovides",capability,"--qf","%{NAME}\\n"))
        except subprocess.CalledProcessError as error:
            raise ValueError("runtime requirement absent from frozen inventory: " + req) from error

    selected = required_closure(targets, lambda name: query("-q", "--requires", name), providers)
    write(attempt/"closure.json", {"packages":sorted(selected)})
    guest(worker,[*rpm,"--root","/tmp/root","--dbpath","/var/lib/rpm","--initdb"],private)
    with script_mounts(worker, root, qemu, source_rpms, selected, attempt/"script-runtime.json") as runtime:
        install_transaction(worker, rpm, [by_name[k] for k in sorted(selected)],
                            [*mounts, *runtime], attempt/"transaction.log")
    actual = guest(worker,[*rpm,"--root","/tmp/root","--dbpath","/var/lib/rpm","-qa","--qf","%{NAME}\\n"],private)
    need(set(actual.splitlines()) == selected, "installed runtime inventory differs")
    groups = verify_groups(root, {name:source_rpms[name] for name in selected}, attempt/"gid_map")
    prove_payload(profile,site,targets,root)
    write(attempt/"installation.json",{"packages":sorted(selected), "verified_group_members":groups,"product":{k:descriptor(v) for k,v in targets.items()}})
    return root
