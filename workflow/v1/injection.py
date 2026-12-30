"""Stage the same wrappers in every private RPM worker through a macro at the start of the private build section."""
import base64
from io import BytesIO
import json
from pathlib import Path
import re
import shlex
import tarfile

from profile import HERE
from provenance import need

GUEST = Path("/tmp/common-orderfile-v1")
EVIDENCE = GUEST / "evidence"
INSTALL_RELINK = {
    "dali3-ui-foundation": {"libdali3-ui-foundation.so.3", "libdali3-ui-components.so.3"},
    "dali3-toolkit": {"libdali3-toolkit.so.3"},
}


def install_relinks(profile):
    names = INSTALL_RELINK.get(profile["package"], set())
    need(names <= {target["soname"] for target in profile["targets"]}, "missing scoped CMake install link")
    return names


def macros(profile, site, stage, objects, orders):
    from build_id_gate import no_build_id_stock

    cc, cxx = (site["guest_compilers"][role] for role in ("cc", "cxx"))
    cfg = {"stage": stage, "exclude": profile["policy"]["exclude_and_record"],
           "targets": profile["targets"], "build_root": site["guest_build_root"],
           "evidence": str(EVIDENCE), "lld": site["guest_lld"]["path"],
           "lld_sha256": site["guest_lld"]["sha256"], "compilers": {},
           "recorder": str(GUEST / "liborderfile-entry.so"), "instrument_objects": sorted(objects),
           "orders": {name: str(GUEST / (name + ".order")) for name in orders},
           "source_clock": site.get("source_clock"), "source_date_epoch": site.get("source_date_epoch"),
           "install_relinks": sorted(install_relinks(profile)) if stage != "clock" else [],
           "no_build_id_stock": no_build_id_stock(profile, site) if stage not in ("observe", "clock") else {}}
    files = {"v1/" + name: (HERE / name).read_bytes() for name in
             ("ld-wrapper", "cc-wrapper", "profile.py", "source_clock.py", "entry-process.c", "process-observer.c")}
    for name in ("native_link.py", "provenance.py"):
        files["generic/" + name] = (HERE.parent / "generic" / name).read_bytes()
    commands = ["export ORDERFILE_LINK_CONFIG=" + str(GUEST / "link.json"),
                "export PYTHONDONTWRITEBYTECODE=1"]
    for var, compiler in (("CC", cc), ("CXX", cxx)):
        aliases = set([Path(compiler["path"]).name, *compiler["names"]])
        need(all(name and Path(name).name == name for name in aliases), "invalid compiler command name")
        for name in sorted(aliases):
            need(name not in cfg["compilers"], "overlapping compiler names")
            cfg["compilers"][name] = {k: compiler[k] for k in ("path", "sha256")}
            commands.append(f"ln -s ../v1/cc-wrapper {shlex.quote(str(GUEST / 'bin' / name))}")
        # Preserve product CC/CXX selections. Intercept only registered PATH aliases.
    commands.append(f"export PATH={GUEST}/bin:$PATH")
    if stage != "clock":
        commands.append("export VERBOSE=1 V=1")
        commands.append(shlex.join([cc["path"], "-shared", "-fPIC", "-pthread", "-O2",
                                    str(GUEST / "v1/process-observer.c"), "-o", str(GUEST / "observer.so")]))
    if stage == "entry":
        commands.append(shlex.join([cc["path"], "-shared", "-fPIC", "-pthread", "-ldl", "-O2",
                                    str(GUEST / "v1/entry-process.c"), "-Wl,-soname,liborderfile-entry.so",
                                    "-o", cfg["recorder"]]))
    files.update({name + ".order": path.read_bytes() for name, path in orders.items()})
    files["link.json"] = json.dumps(cfg).encode()
    files["env"] = ("\n".join(commands) + "\n").encode()
    buf = BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in files.items():
            item = tarfile.TarInfo(name)
            item.size = len(data)
            item.mode = 0o755 if name.endswith("-wrapper") else 0o644
            tar.addfile(item, BytesIO(data))
    payload = base64.b64encode(buf.getvalue()).decode()
    # The RPM preamble runs in the same shell as the product's build section.
    # Fail on a reused directory. Never overwrite an earlier build.
    setup = (f"mkdir -m 700 {GUEST} && mkdir {GUEST}/bin && "
             f"echo {payload} | base64 -d | tar -xz -C {GUEST} && . {GUEST}/env || exit 1")
    return [("orderfile_workflow_init", setup)]


def stage_spec(path, profile=None):
    """Stage observation hooks in the private checkout."""
    original = path.read_bytes()
    marker = rb"(?m)^%build[ \t]*(?:#[^\r\n]*)?\r?$"
    need(len(re.findall(marker, original)) == 1 and b"%{orderfile_workflow_init}" not in original,
         "ambiguous RPM build section")
    staged = re.sub(marker, lambda hit: hit[0] + b"\n%{orderfile_workflow_init}", original)
    names = install_relinks(profile) if profile else set()
    if names:
        install = list(re.finditer(rb"(?m)^%install[ \t]*(?:#[^\r\n]*)?\r?$", staged))
        need(len(install) == 1, "ambiguous RPM install section")
        begin = install[0].end()
        following = re.search(rb"(?m)^%(?:check|pre|post|preun|postun|pretrans|posttrans|files|changelog)\b", staged[begin:])
        need(following, "cannot bind the end of the RPM install section")
        end = begin + following.start()
        evidence = EVIDENCE / "install-payload.sha256"
        paths = [target["install_path"] for target in profile["targets"] if target["soname"] in names]
        checks = ["test -n \"$RPM_BUILD_ROOT\"", "test ! -e " + str(evidence)]
        for member in paths:
            need(re.fullmatch(r"usr/lib/[A-Za-z0-9_.+-]+", member), "unsafe install receipt path")
            checks.append(f'real=$(readlink -f -- "$RPM_BUILD_ROOT/{member}")')
            checks.append('case "$real" in "$RPM_BUILD_ROOT/"*) ;; *) exit 1;; esac')
            checks.append(f'sha256sum -- "$RPM_BUILD_ROOT/{member}" >> {evidence}')
        setup = (f"\nexport ORDERFILE_LINK_CONFIG={GUEST}/link.json ORDERFILE_LINK_PHASE=install "
                 f"PYTHONDONTWRITEBYTECODE=1\nexport PATH={GUEST}/bin:$PATH\nexport VERBOSE=1 V=1")
        staged = staged[:begin] + setup.encode() + staged[begin:end] + ("\n" + "\n".join(checks) + "\n\n").encode() + staged[end:]
    path.write_bytes(staged)


def source_style(profile, checkout, gbs_root, gbs_profile):
    """Pre-export a verified SRPM member checkout without archiving the packaging directory as Source0."""
    if not profile.get("source_members"):
        return []
    import shutil
    import subprocess
    spec = checkout/profile["spec"]
    fmt = "%{NAME}-%{VERSION}-%{RELEASE}"
    nvr = subprocess.check_output(["rpmspec","-q","--srpm","--qf",fmt,spec],text=True,
                                  stderr=subprocess.PIPE).strip()
    need(re.fullmatch(r"[A-Za-z0-9_.+~-]+",nvr), "cannot bind RPM source NVR")
    dist = gbs_profile.removeprefix("profile.")
    need(re.fullmatch(r"[A-Za-z0-9_-]+",dist),"invalid GBS profile")
    dest = gbs_root/"local/sources"/dist/nvr
    dest.parent.mkdir(parents=True,exist_ok=True)
    shutil.copytree(spec.parent,dest)
    return ["--style=tar"]
