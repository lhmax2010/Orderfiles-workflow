"""Build stock evidence from a clean source checkout. All durable inputs are hashed."""
from configparser import ConfigParser
from pathlib import Path
import re
import shlex
import shutil
import subprocess

from admission import guest_file
from gbs_package import prepare_config
from resources import build_slot
from rpm_temp import GUEST_RPM_MACRO, guest_rpm_mount, rpm_args
from provenance import artifact, descriptor, need, read, sha, write

RPM_ID = "%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SIGMD5}\\n"


def guest(worker, argv, extra=()):
    if "/usr/bin/rpm" in argv[:2]:
        i = argv.index("/usr/bin/rpm") + 1
        argv = [*argv[:i], *GUEST_RPM_MACRO, *argv[i:]]
        extra = (*extra, *guest_rpm_mount())
    return subprocess.check_output(["bwrap", "--unshare-all", "--die-with-parent", "--ro-bind", worker, "/",
                                    "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", *extra, *argv],
                                   text=True)


def installed_ids(worker):
    rows = guest(worker, ["/usr/bin/rpm", "-qa", "--qf", RPM_ID]).splitlines()
    need(rows and len(rows) == len(set(rows)) and all(re.fullmatch(r"[^|\n]+\|\d+\|[^|]+\|[^|]+\|[^|]+\|[0-9a-f]{32}", r)
                                                     for r in rows), "guest RPM identity incomplete")
    return sorted(rows)


def freeze(worker, cache, buildconf, out, site=None, targets=None, arch=None):
    inventory = installed_ids(worker)
    expected = set(inventory)
    repo = out / "repo"
    repo.mkdir(parents=True)
    packages = {}
    for path in sorted(cache.rglob("*.rpm")):
        key = subprocess.check_output(rpm_args("-qp", "--qf", RPM_ID, path), text=True).strip()
        if key not in expected:
            continue
        dest = repo / path.name
        if key in packages:
            need(sha(path) == packages[key]["sha256"], "ambiguous dependency RPM")
            continue
        need(not dest.exists(), "dependency filename collision")
        shutil.copyfile(path, dest)
        packages[key] = descriptor(dest)
    need(expected == packages.keys(), "FROZEN_DEPENDENCY_MISSING " + str(sorted(expected - packages.keys())))
    shutil.copyfile(buildconf, out / "build.conf")
    extra, source_metadata = {}, {}
    if site is not None:
        from runtime_repo import supplement
        extra, source_metadata = supplement(site,cache,arch,targets,repo)
    subprocess.run(["createrepo_c", "--quiet", repo], check=True)
    lock = {"inventory": inventory, "packages": packages, "buildconf": descriptor(out / "build.conf"),
            "extra":extra,"source_repomd":source_metadata, "metadata": descriptor(repo / "repodata/repomd.xml")}
    write(out / "freeze.json", lock)
    return out / "freeze.json"


def verify_freeze(path, worker=None):
    lock = read(path)
    actual = {p.resolve() for p in (path.parent / "repo").glob("*.rpm")}
    verified = {artifact(path.parent, row).resolve() for row in [*lock["packages"].values(),*lock.get("extra",{}).values()]}
    need(verified == actual and set(lock["inventory"]) == lock["packages"].keys(), "frozen RPM closure differs")
    for key in ("buildconf", "metadata"):
        artifact(path.parent, lock[key])
    from xml.etree import ElementTree
    repo = path.parent/"repo"
    index = artifact(path.parent, lock["metadata"])
    need(index.resolve() == (repo/"repodata/repomd.xml").resolve() and
         all(p.is_relative_to(repo.resolve()) for p in verified), "frozen repository path differs")
    for entry in ElementTree.parse(index).findall("{*}data"):
        rel = Path(entry.find("{*}location").attrib["href"])
        check = entry.find("{*}checksum")
        need(not rel.is_absolute() and ".." not in rel.parts and (repo/rel).resolve().is_relative_to(repo.resolve())
             and check is not None and check.get("type") == "sha256" and sha(repo/rel) == check.text,
             "FROZEN_REPOSITORY_METADATA_CHANGED")
    if worker:
        need(installed_ids(worker) == lock["inventory"], "guest RPM database differs from frozen closure")
    return lock


def run_build(profile, site, folder, observation, frozen, retry):
    from injection import macros, stage_spec
    previous = sorted(folder.glob("try-*/build-command.json"))
    success = folder / "complete.json"
    if success.is_file():
        return Path(read(success)["attempt"])
    need(not previous or len(previous) == 1 and retry and retry.is_file() and retry.stat().st_size,
         "bootstrap build retry requires evidence and is limited to one")
    folder.mkdir(parents=True, exist_ok=True)
    from tempfile import mkdtemp
    out = Path(mkdtemp(dir=folder, prefix="try-"))
    source = Path(site["source"]).resolve(strict=True)
    git = ["git", "-C", source]
    need(not subprocess.check_output([*git, "status", "--porcelain"]), "dirty product checkout")
    head = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    checkout = out / "source"
    subprocess.run(["git", "clone", "-q", "--local", "--no-hardlinks", source, checkout], check=True)
    subprocess.run(["git", "-C", checkout, "checkout", "-q", "--detach", head], check=True)
    cfg, name = prepare_config(Path(site["gbs_conf"]), out)
    need("profile." + name == site["gbs_profile"], "unexpected GBS profile")
    config = ConfigParser(interpolation=None)
    config.read(cfg)
    for section in ("general", site["gbs_profile"]):
        config[section]["tmpdir"] = str(out/"tmp")
    with cfg.open("w") as stream:
        config.write(stream)
    spec = Path(profile["spec"])
    arch = profile["architecture"]
    argv = ["gbs", "-c", cfg, "build", "-A", arch, "-B", out/"GBS-ROOT", "--threads", "1",
            "--spec", spec.name, "--packaging-dir", str(spec.parent)]
    if observation:
        verify_freeze(frozen)
        argv += ["--include-all", "--skip-conf-repos", "-R", frozen.parent/"repo", "-D", frozen.parent/"build.conf"]
    elif site.get("source_date_epoch"):
        argv += ["--include-all"]
    if observation or site.get("source_date_epoch"):
        stage_spec(checkout / spec, profile if observation else None)
        for k, v in macros(profile, site, "observe" if observation else "clock", [], {}):
            argv += ["--define", k + " " + v]
    from injection import source_style
    argv += source_style(profile, checkout, out/"GBS-ROOT", site["gbs_profile"])
    with build_slot(site, out) as resources:
        write(out/"build-command.json", {"argv": list(map(str, argv)), "git": head, "resources": resources,
                                         **({"source_date_epoch": site["source_date_epoch"]}
                                            if site.get("source_date_epoch") else {}),
                                         "spec": descriptor(checkout/spec), "repair": descriptor(retry) if retry else None})
        with (out/"gbs.log").open("xb") as log:
            result = subprocess.run(argv, cwd=checkout, stdout=log, stderr=subprocess.STDOUT)
        if result.returncode:
            errors = (out/"gbs.log").read_text(errors="replace")
            for reason in ("LINKER_NOT_LLD", "PRODUCT_LINKER_IDENTITY_MISMATCH", "PRODUCT_COMPILER_IDENTITY_MISMATCH", "PRODUCT_LINKER_UNPROVEN"):
                need(reason not in errors, reason)
            raise ValueError("GBS failed; inspect retained gbs.log")
    write(success, {"attempt": str(out)})
    return out


def worker_path(out, arch):
    return (out / "GBS-ROOT/local/BUILD-ROOTS" / ("scratch." + arch + ".0")).resolve(strict=True)


def elf_outputs(profile, site, worker):
    tree = guest_file(worker, site["guest_build_root"])
    result = {}
    for t in profile["targets"]:
        for v in t["variants"]:
            files = [p for p in tree.glob(v["output"]) if p.is_file() and not p.is_symlink()]
            need(len(files) <= 1 and (files or v["name"] != t["installed_variant"]), "target output unknown or ambiguous")
            if files:
                result[str(files[0].relative_to(tree))] = descriptor(files[0])
    return result


def rpm_inventory(folder, profile, site):
    """Select by actual regular payload or SONAME symlink and workload executable."""
    paths = {"/" + t.get("install_path", site["libdir"] + "/" + t["soname"]) for t in profile["targets"]}
    # A device launcher is supplied by the pinned image, not by the target SRPM.
    required = set() if profile["collection"] == "device-sdb" else {
        w["argv"][0] for w in profile["workloads"].values() if not w["argv"][0].startswith("/of-tools/")
    }
    arch = profile["architecture"]
    selected = {}
    found = set()
    for rpm in (folder/"GBS-ROOT/local/repos").glob(f"*/*/RPMS/*.rpm"):
        files = set(subprocess.check_output(rpm_args("-qpl", rpm), text=True).splitlines())
        matches = (paths | required) & files
        ext = {p for p in paths if p + ".extension-kdbus" in files and any(
            t["installed_variant"] == "kdbus" and p.endswith("/" + t["soname"]) for t in profile["targets"])}
        if matches or ext:
            name = subprocess.check_output(rpm_args("-qp", "--qf", "%{NAME}", rpm), text=True)
            need(name not in selected, "duplicate target subpackage")
            selected[name] = rpm
            found.update(matches | ext)
    need(found == paths | required, "RPM payload lacks target or workload")
    return selected


def payload_digest(rpm):
    import hashlib
    h = hashlib.sha256()
    with subprocess.Popen(["rpm2cpio", rpm], stdout=subprocess.PIPE) as p:
        for chunk in iter(lambda: p.stdout.read(1 << 20), b""):
            h.update(chunk)
        need(p.wait() == 0, "cannot read RPM payload")
    return h.hexdigest()


def verify_observation(row, relinks=()):
    from injection import EVIDENCE
    before = row["argv"]
    after = row["actual_argv"]
    extra = []
    if row["selected"]:
        name = row["soname"]
        base = EVIDENCE / "build-phase" if name in relinks and row.get("phase") == "build" else EVIDENCE
        extra = ["-Map=" + name + ".map", "--reproduce=" + str(base / name / "link.tar")]
    need(after == before + extra and not row["deviations"], "OBSERVER_CHANGED_ARGUMENTS")


def elf_difference(left,right):
    from elftools.elf.elffile import ELFFile
    from hashlib import sha256
    def sections(path):
        with Path(path).open("rb") as f:
            elf = ELFFile(f)
            return {s.name:sha256(s.data()).hexdigest() for s in elf.iter_sections() if s["sh_type"]!="SHT_NOBITS"}
    a,b = sections(left),sections(right)
    changed = sorted(k for k in a.keys()|b.keys() if a.get(k)!=b.get(k))
    kind = "BUILD_ID_CHANGED" if changed==[".note.gnu.build-id"] else "PRE_STRIP_ELF_CHANGED"
    if changed == [".GCC.command.line"]:
        kind = "RECORDED_COMPILER_ARGV_CHANGED"
    if changed and all(k.startswith((".debug_",".zdebug_")) for k in changed):
        kind = "DEBUG_CONTENT_CHANGED"
        def directories(path):
            with Path(path).open("rb") as f:
                dwarf = ELFFile(f).get_dwarf_info()
                return {c.get_top_DIE().attributes["DW_AT_comp_dir"].value for c in dwarf.iter_CUs()
                        if "DW_AT_comp_dir" in c.get_top_DIE().attributes}
        if directories(left)!=directories(right):
            kind = "BUILD_PATH_CHANGED"
    return {"kind":kind,"sections":changed}


def equivalent(left, right, original, observed, out, logs=None, spec=None):
    need(left and left.keys() == right.keys() and original.keys() == observed.keys(), "product target inventory differs")
    differences = {}
    for key in left:
        for row in (left[key], right[key]):
            artifact(out, row)
        if left[key]["sha256"] != right[key]["sha256"]:
            differences[key] = elf_difference(left[key]["path"],right[key]["path"])
    from payload import build_window, timestamp_difference
    windows = None
    payloads = {}
    for name, rpm in original.items():
        left_digest, right_digest = payload_digest(rpm), payload_digest(observed[name])
        row = {"ordinary_sha256": left_digest, "observed_sha256": right_digest}
        if left_digest != right_digest:
            try:
                if windows is None and logs is not None:
                    need(len(logs) == 2 and spec, "GBS_BUILD_WINDOW_UNPROVEN")
                    windows = [build_window(log, spec) for log in logs]
                mtimes = timestamp_difference(rpm, observed[name], windows)
                if mtimes:
                    row.update(deviation="RPM_CPIO_MTIME_ONLY", changed_mtime_fields=mtimes)
                else:
                    differences[name] = "RPM_PAYLOAD_CHANGED"
            except ValueError as error:
                differences[name] = str(error)
        payloads[name] = row
    write(out / "equivalence.json", {"ordinary": left, "observed": right, "differences": differences,
                                     "rpm_payloads": payloads, "gbs_windows_unix": windows,
                                     "gbs_logs": [descriptor(log) for log in logs] if logs else [],
                                     "status": "NO-GO" if differences else "PASS"})
    need(not differences, "BOOTSTRAP_NOT_EQUIVALENT " + str(differences))


def verify_linker(worker, declared, recorded):
    actual = guest_file(worker, recorded["path"])
    need(sha(actual) == recorded["sha256"] == declared["sha256"], "PRODUCT_LINKER_IDENTITY_MISMATCH")


def check_source(profile, source):
    if "source_members" in profile:
        members = {}
        for item in profile["source_members"]:
            path = Path(item["path"])
            need(not path.is_absolute() and ".." not in path.parts and path not in members,"invalid source member")
            need((source/path).resolve().is_relative_to(source),"source member outside checkout")
            artifact(source,item)
            members[path] = item["sha256"]
        packaging = Path(profile["spec"]).parent
        actual = {f.relative_to(source) for f in (source/packaging).rglob("*") if f.is_file()}
        need(set(members)==actual,"source checkout differs from snapshot members")
        return {"verified_members":len(members)}
    if "source_rpm_sha256" in profile:
        from build import extract_rpm
        from tempfile import TemporaryDirectory
        import os
        archive = Path(os.environ["ORDERFILE_SOURCE_RPM"]).resolve(strict=True)
        need(sha(archive)==profile["source_rpm_sha256"],"source RPM digest differs")
        with TemporaryDirectory() as tmp:
            folder=Path(tmp)
            extract_rpm(archive,folder)
            for file in folder.rglob("*"):
                if file.is_file():
                    need(sha(file)==sha((source/profile["spec"]).parent/file.relative_to(folder)),"source member differs")
        return descriptor(archive)
    return {"revision":subprocess.check_output(["git","-C",source,"rev-parse","HEAD"],text=True).strip()}


def bootstrap(profile, site, root, retry, reevaluate=False):
    from injection import EVIDENCE, install_relinks
    from bootstrap_root import installed_root
    arch = profile["architecture"]
    source = Path(site["source"]).resolve(strict=True)
    check_source(profile,source)
    from checkpoint import ordinary_checkpoint, retained_stock_freeze, retained_stock_ordinary
    need(not site.get("source_date_epoch_error"), site.get("source_date_epoch_error", "invalid stock clock"))
    retained = None
    if reevaluate:
        from checkpoint import retained_pair
        retained = retained_pair(profile, site, root)
    cached = retained[:2] if retained else ordinary_checkpoint(profile, site, root, retry)
    prior_ordinary = None if cached else retained_stock_ordinary(profile, site, root)
    normal = cached[0] if cached else (prior_ordinary or run_build(profile, site, root/"ordinary", False, None, retry))
    worker = worker_path(normal, arch)
    guest_build_root = "/" + str((worker/".build.packages").resolve(strict=True).relative_to(worker) / "BUILD")
    need(site.get("guest_build_root",guest_build_root)==guest_build_root,"declared BUILD root differs from worker")
    libdir = guest(worker,["/usr/bin/rpm","--eval","%{_libdir}"]).strip().lstrip("/")
    need(site.get("libdir",libdir)==libdir,"declared libdir differs from worker")
    log = (normal/"gbs.log").read_text(errors="replace")
    suffixes=set(re.findall(r"/BUILDROOT/" + re.escape(profile["package"]) + r"-[^/\s]+\.([A-Za-z0-9_]+)/",log))
    need(len(suffixes)==1,"cannot infer RPM buildroot architecture suffix")
    rpm_arch=suffixes.pop()
    need(site.get("rpm_arch",rpm_arch)==rpm_arch,"RPM buildroot suffix differs")
    discovered = {"guest_build_root":guest_build_root,"rpm_arch":rpm_arch,"libdir":libdir}
    site = {**site,**discovered}
    configs = list((normal/"tmp").rglob(site["gbs_profile"].removeprefix("profile.") + ".conf"))
    need(len(configs) == 1, "resolved GBS buildconf missing or ambiguous")
    rpms = rpm_inventory(normal,profile,site)
    from build_id_gate import check_injection_scope, no_build_id_stock, ordinary_product_gate
    if no_build_id_stock(profile, site):
        report = root/"product-build-id-ordinary.json"
        if report.exists():
            # Replay against the actual retained payload in a fresh receipt directory.
            from tempfile import mkdtemp
            destination = Path(mkdtemp(dir=root, prefix="stock-gate-"))
        else:
            destination = root
        discovered["ordinary_build_id_gate"] = ordinary_product_gate(
            profile, site, normal, worker, rpms, destination)
        discovered["ordinary_worker"] = str(worker)
    lock = cached[1] if cached else root/"frozen/freeze.json"
    if prior_ordinary:
        prior_freeze = prior_ordinary.parent.parent/"frozen/freeze.json"
        lock = retained_stock_freeze(site, root, prior_ordinary) or (prior_freeze if prior_freeze.is_file() else lock)
    if not lock.exists():
        from tempfile import mkdtemp
        temp = Path(mkdtemp(dir=root, prefix="freeze-"))
        # Freeze in its final path so receipts remain valid after restart.
        if (root/"frozen").exists():
            (root/"frozen").rename(temp/"incomplete")
        lock = freeze(worker, normal/"GBS-ROOT/local/cache", configs[0], root/"frozen",site,rpms,arch)
    frozen = verify_freeze(lock, worker)
    if "expected_repomd" in site:
        need(frozen.get("source_repomd") == site["expected_repomd"],
             "ordinary GBS repository metadata differs from the pinned mirror")
    runtime = site.get("compiler_rt")
    if runtime:
        pinned = [ref for ref in (*frozen["packages"].values(), *frozen.get("extra", {}).values())
                  if ref["sha256"] == runtime["rpm_sha256"]]
        # Preflight can refuse just Temporal if the ordinary snapshot lacks the approved runtime.
        discovered["compiler_rt"] = {**runtime, "rpm": str(artifact(lock.parent, pinned[0])) if len(pinned) == 1 else None}
    from toolchain import ordinary_compilers
    ordinary_toolchain = ordinary_compilers(worker,site,guest_file(worker,site["guest_build_root"]),
                                           (normal/"gbs.log").read_text(errors="replace"))
    write(root/"ordinary-toolchain.json",ordinary_toolchain)
    src = elf_outputs(profile, site, worker)
    observed_site = site
    if site.get("source_clock") and not site.get("source_date_epoch"):
        from payload import build_window
        from profile import match_target
        from toolchain import elf_compile_epoch
        clock = site["source_clock"]
        selected_clock, = (row for path, row in src.items()
                           if match_target(profile["targets"], path)[slice(None, None, 2)] == (clock["soname"], True))
        epoch = elf_compile_epoch(artifact(normal, selected_clock))
        start, end = build_window(normal/"gbs.log", Path(profile["spec"]).name)
        need(start <= epoch <= end, "ordinary ELF compilation timestamp outside the GBS window")
        observed_site = {**site, "source_clock": {**clock, "epoch": epoch}}
    observed = retained[2] if retained else run_build(profile, observed_site, root/"observation", True, lock, retry)
    obs_worker = worker_path(observed, arch)
    verify_freeze(lock, obs_worker)
    if site.get("source_date_epoch"):
        from toolchain import pinned_compile_records
        pinned_compile_records(obs_worker, site, "observe")
    dst = elf_outputs(profile, site, obs_worker)
    evidence = guest_file(obs_worker, str(EVIDENCE))
    rows = [read(p) for p in evidence.glob("*.json")]
    from build import verify_link_targets, installed_payload_receipt
    selected = verify_link_targets(rows, profile["targets"], Path(site["guest_build_root"]), {}, install_relinks(profile))
    check_injection_scope(profile, site, selected)
    for row in rows:
        verify_observation(row, install_relinks(profile))
        verify_linker(obs_worker, site["guest_lld"], row["linker"])
        if row["selected"] and selected[row["soname"]] is row:
            need(row["output"] in dst and row["exit"] == 0 and row["output_sha256"] == dst[row["output"]]["sha256"],
                 "observed link output differs")
    installed_payload_receipt(profile, evidence, selected, (observed/"gbs.log").read_text(errors="replace"),
                              obs_worker, site["guest_build_root"])
    from toolchain import inspect_tools, route_reasons
    tools = None
    try:
        tools = inspect_tools(obs_worker, site, profile, selected, evidence)
        tools["ordinary"] = ordinary_toolchain
        verdict = {"observed": tools, "routes": route_reasons(tools, site)}
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        verdict = {"status": "NO-GO", "reason": str(error)}
    write(root/"toolchain.json", verdict)
    equivalent(src, dst, rpms, rpm_inventory(observed, profile, site), root,
               (normal/"gbs.log", observed/"gbs.log"), Path(profile["spec"]).name)
    need("observed" in verdict, verdict.get("reason", "PRODUCT_TOOLCHAIN_UNPROVEN"))
    rootfs = installed_root(worker, rpms, profile, site, lock, root)
    return {"status":"PASS", "ordinary":str(normal), "site":{**discovered,"stock_worker":str(obs_worker),"stock_log":str(observed/"gbs.log"),
            "installed_root":str(rootfs),"offline_repo":str(lock.parent/"repo"),"buildconf":str(lock.parent/"build.conf"),
            "freeze":descriptor(lock),"evidence_dir":str(evidence),"observed_links":selected,"toolchain":tools},
            "ordinary_log":descriptor(normal/"gbs.log"),"observed_log":descriptor(observed/"gbs.log")}
