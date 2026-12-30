"""Run a fresh private GBS build and retain evidence from the actual worker."""
from pathlib import Path
import os
import re
import shlex
import shutil
import subprocess

from admission import deployment_config, guest_file
from cmake_deployment import linked_for_deployment, requires_edit, require_same_edit
from deployment import deployment_sections
from elf_inventory import meson_runpath_prover
from gbs_package import prepare_config
from identity import image, parse_map
from injection import EVIDENCE, GUEST, install_relinks, macros, stage_spec
from native_link import ORDER, actual_order_scope, take_option
from profile import match_target
from rpm_temp import rpm_args
from provenance import artifact, descriptor, need, read, sha, write, parse_json
from release_validator import archive_inputs, response_policy
from replay import archive_index, archive_member_sha


def worker_artifact(worker, row):
    path = guest_file(worker, row["path"])
    need(sha(path) == row["sha256"], "worker artifact changed")
    return path


def native_order_log(log, selected):
    """Recover exact wrapper records interleaved with GBS compiler output."""
    marker = "ORDERFILE_LLD "
    commands = {shlex.join([row["linker"]["path"], *row["actual_argv"]]) for row in selected.values()
                if any(arg.startswith(ORDER + "=") for arg in row["actual_argv"])}
    result = []
    for line in log.splitlines():
        prefix, separator, command = line.partition(marker)
        if separator and "symbol-ordering-file" in line:
            need("symbol-ordering-file" not in prefix and command in commands,
                 "wrapper log differs from captured native orderfile invocation")
            line = marker + command
        result.append(line)
    return "\n".join(result)


def bind_compile_record(records, worker, record, allow_identical_repeat=False):
    key = record["object"]["path"]
    previous = records.get(key)
    if previous is not None:
        need(allow_identical_repeat and previous.get("depfile") and record.get("depfile")
             and {k: v for k, v in record.items() if k != "depfile"}
             == {k: v for k, v in previous.items() if k != "depfile"}
             and record["depfile"]["sha256"] == previous["depfile"]["sha256"],
             "object compiled twice without independent TU identity")
        worker_artifact(worker, record["depfile"])
        worker_artifact(worker, previous["depfile"])
        return
    records[key] = record


def installed_path(profile, site, name):
    target, = [t for t in profile["targets"] if t["soname"] == name]
    return "/" + target.get("install_path", site["libdir"] + "/" + name)


def extract_rpm(rpm, root):
    # Even a symlink in the package can only write into this private directory.
    root = root.resolve(strict=True)
    argv = ["bwrap", "--unshare-all", "--die-with-parent", "--ro-bind", "/", "/",
            "--bind", root, root, "--chdir", root, "cpio", "-idmu", "--quiet", "--no-absolute-filenames"]
    with subprocess.Popen(["rpm2cpio", rpm], stdout=subprocess.PIPE) as source:
        subprocess.run(argv, stdin=source.stdout, check=True)
        need(source.wait() == 0, "RPM extraction failed")


def product_root(site, worker, out, rpms, candidates):
    root = out / "payload"
    root.mkdir()
    installed = Path(site["installed_root"])
    fmt = "%{NAME}\n"
    from bootstrap import guest
    selection = guest(worker, ["/usr/bin/rpm","--dbpath","/tmp/db","-qa","--qf",fmt],
                      ["--ro-bind", str(installed/"var/lib/rpm"), "/tmp/db"]).splitlines()
    used = {}
    for rpm in rpms:
        name = subprocess.check_output(rpm_args("-qp", "--qf", "%{NAME}", rpm), text=True)
        if name in selection:
            need(name not in used, "multiple RPMs for installed name")
            extract_rpm(rpm, root)
            used[name] = rpm
    need(used, "no built RPM matches the installed product inventory")
    for soname in candidates:
        directory = root / site["libdir"]
        extensions = sorted(directory.glob(soname + "*.extension-kdbus"))
        if not extensions:
            continue
        stem = soname.partition("-")[0]
        expected = (f'for FILE in /{site["libdir"]}/{stem}*.so.*.extension-kdbus; '
                    'do mv "$FILE" "${FILE%.extension-kdbus}"; done')
        scripts = [subprocess.check_output(rpm_args("-qp", "--scripts", rpm), text=True).splitlines()
                   for rpm in used.values()]
        need(scripts.count(["postinstall scriptlet (using /bin/sh):", expected]) == 1
             and set(directory.glob(stem + "*.so.*.extension-kdbus")) == set(extensions),
             "extension inventory or original product rename script differs")
        for path in extensions:
            path.replace(path.with_suffix(""))
    return root, {k: descriptor(v) for k, v in used.items()}


def verify_dep_target(worker, lhs, record, obj, source_root):
    targets = shlex.split(lhs)
    cwd = Path(record["cwd"])
    outputs, _ = take_option(record["argv"], "-o")
    need(len(targets) == len(outputs) == 1 and Path(os.path.normpath(cwd/outputs[0])) == obj,
         "compiler output or depfile target differs")
    label = Path(targets[0])
    if Path(os.path.normpath(cwd/label)) == obj:
        return
    # CMake uses the top-level build directory for -MT in subdirectories,
    # even when -o and the compiler cwd are local to the nested directory.
    mt, _ = take_option(record["argv"], "-MT")
    need(mt == targets and not label.is_absolute() and ".." not in label.parts,
         "compiler depfile target differs")
    proofs = []
    for parent in cwd.parents:
        if not parent.is_relative_to(source_root) or parent/label != obj:
            continue
        cache = worker/str(parent/"CMakeCache.txt").lstrip("/")
        if cache.is_file():
            text = guest_file(worker, str(parent/"CMakeCache.txt")).read_text()
            if f"CMAKE_CACHEFILE_DIR:INTERNAL={parent}" in text.splitlines():
                proofs.append(parent)
    need(len(proofs) == 1, "compiler depfile -MT lacks a unique CMake build directory")


def prove_archive_member(worker, archive, member, source_root, compile_records, closure, indexes):
    """Bind the extracted Map member to the LLD input and one captured TU."""
    path = guest_file(worker, str(archive))
    if path not in indexes:
        archive_hash = sha(path)
        need(closure.get(str(archive).lstrip("/")) == archive_hash, "archive bytes differ from link reproduce")
        indexes[path] = (*archive_index(path), archive_hash)
    thin, index, archive_hash = indexes[path]
    entries = index.get(member, ())
    need(len(entries) == 1 and not Path(member).is_absolute() and ".." not in Path(member).parts,
         "unbound or ambiguous project archive member: " + member)
    if thin:
        obj = archive.parent / member
        member_hash = closure.get(str(obj).lstrip("/"))
    else:
        member_hash = archive_member_sha(worker, path, member, thin, entries[0])
        candidates = [Path(key) for key, value in compile_records.items()
                      if Path(key).is_relative_to(source_root) and Path(key).name == member
                      and value["object"]["sha256"] == member_hash]
        need(len(candidates) == 1, "extracted project archive member has no unique captured TU: " + member)
        obj, = candidates
    need(member_hash, "member bytes missing from link reproduce")
    proof = {"archive": {"path": str(path), "sha256": archive_hash}, "name": member, "sha256": member_hash}
    return obj, proof


def build_side(worker, row, target, compile_records, arch, bindings):
    name = target["soname"]
    ev = guest_file(worker, str(EVIDENCE)) / name
    mapping = ev / (name + ".map")
    elf = worker_artifact(worker, row["elf"])
    closure = ev / "link.tar"
    _, args, members = archive_inputs(closure)
    labels = {r.input.rsplit(":(", 1)[0] for r in parse_map(mapping.read_text()).values()}
    instructions, objects, instrumented = [], [], []
    archives = {}
    source_root = Path(target["source_root"])
    for label in sorted(labels):
        guest_object = Path(os.path.normpath(Path(row["cwd"]) / label))
        archive_member = re.fullmatch(r"(.+\.a)\(([^()]+)\)", label)
        archive_proof = None
        if archive_member:
            archive, member = archive_member.groups()
            guest_archive = Path(os.path.normpath(Path(row["cwd"]) / archive))
            if guest_archive.is_relative_to(source_root):
                guest_object, archive_proof = prove_archive_member(
                    worker, guest_archive, member, source_root, compile_records, members, archives)
        record = compile_records.get(str(guest_object))
        if not record:
            need(not (guest_object.is_relative_to(Path(target["source_root"])) and
                      (label.endswith(".o") or ".a(" in label)), "project input has no captured TU")
            continue
        obj = worker_artifact(worker, record["object"])
        expected = archive_proof["sha256"] if archive_proof else members.get(str(guest_object).lstrip("/"))
        need(expected == sha(obj), "ET_REL differs from actual link")
        dep = worker_artifact(worker, record["depfile"])
        line = dep.read_text().replace("\\\n", " ").splitlines()[0]
        lhs, sep, rhs = line.partition(":")
        guest_cwd = Path(record["cwd"])
        need(sep, "compiler dependency line has no target separator")
        verify_dep_target(worker, lhs, record, guest_object, Path(target["source_root"]))
        main = shlex.split(rhs)[0]
        guest_src = Path(os.path.normpath(guest_cwd / main))
        cwd, src = guest_file(worker, str(guest_cwd)), guest_file(worker, str(guest_src))
        logical = guest_src.relative_to(source_root)
        normalized = bindings / (dep.parent.name + ".d")
        binding = f"{shlex.quote(os.path.relpath(obj,cwd))}: {shlex.quote(os.path.relpath(src,cwd))}\n"
        if normalized.exists():
            need(normalized.read_text() == binding, "shared object TU binding differs")
        else:
            normalized.write_text(binding)
        objects.append({"map_label": label, "object": descriptor(obj), "tu": {
            "cwd": str(cwd), "id": str(logical), "source": descriptor(src), "depfile": descriptor(normalized),
            "original_depfile": descriptor(dep), "build_cwd": str(guest_cwd), "source_root": str(source_root)}})
        if archive_proof:
            objects[-1]["archive_member"] = archive_proof
        instructions.append(str(guest_object))
        if record["instrumented"]:
            instrumented.append(str(guest_object))
    need(objects, "no target TU bound to linker closure and compiler records")
    return {"elf": descriptor(elf), "map": descriptor(mapping), "closure": descriptor(closure),
            "build_id": image(elf, 3, arch)[0], "objects": objects}, instructions, instrumented


def verify_link_targets(links, targets, guest_root, orders, relinks=()):
    """Resolve actual -o relative to the recorded guest cwd before admitting orders."""
    selected, preparatory = {}, {}
    for row in links:
        outputs, _ = take_option(row["actual_argv"], "-o")
        need(len(outputs) <= 1, "ambiguous native link output")
        path = Path(os.path.normpath(Path(row["cwd"]) / (outputs[0] if outputs else "a.out")))
        inside = path.is_relative_to(guest_root)
        label = str(path.relative_to(guest_root)) if inside else str(path)
        target = match_target(targets, label) if inside else (None, None, False)
        name, _, chosen = target
        need(label == row["output"] and target == (row["soname"], row["variant"], row["selected"]),
             "native link output or variant differs")
        phase = row.get("phase", "build")
        need(phase in ("build", "install") and (not chosen or phase == "build" or name in relinks),
             "undeclared native install link")
        product = chosen and phase == ("install" if name in relinks else "build")
        flags, _ = take_option(row["actual_argv"], ORDER)
        need(flags == ([str(orders[name])] if product and name in orders else []),
             "orderfile passed outside the selected Release variant")
        if chosen:
            group = selected if product else preparatory
            need(name not in group and row["exit"] == 0, "duplicate or failed selected native link in " + phase)
            group[name] = row
    need(selected.keys() == {t["soname"] for t in targets}, "selected target link missing")
    need(preparatory.keys() == set(relinks)
         and all(row["output"] == selected[name]["output"] for name, row in preparatory.items()),
         "install link does not replace the captured build link")
    return selected


def installed_payload_receipt(profile, ev, selected, log, worker=None, guest_root=None):
    """Prove that CMake installed the final link bytes before RPM processing."""
    relinks = install_relinks(profile)
    if not relinks:
        return {}
    marker = "-- Installing: "
    begin, = [i for i, line in enumerate(log.splitlines()) if "Executing(%install):" in line]
    install_log = log.splitlines()[begin + 1:]
    receipt = ev/"install-payload.sha256"
    files = {}
    for line in receipt.read_text().splitlines():
        checksum, path = line.split("  ", 1)
        need(re.fullmatch(r"[0-9a-f]{64}", checksum) and Path(path).is_absolute() and path not in files,
             "invalid or duplicate pre-strip install receipt")
        files[path] = checksum
    results = {}
    for target in profile["targets"]:
        name = target["soname"]
        if name not in relinks:
            continue
        member = target["install_path"]
        path, = [p for p in files if p.endswith("/" + member) and "/BUILDROOT/" in p]
        installed = str(Path(path).with_name(Path(selected[name]["output"]).name))
        need(sum(line.endswith(marker + installed) for line in install_log) == 1,
             "CMake install log does not bind the pre-strip receipt: " + name)
        row = selected[name]
        report = {"artifacts": descriptor(receipt), "installed": installed, "sha256": files[path]}
        if requires_edit(profile, name):
            need(worker and guest_root, "missing CMake install evidence worker")
            linked = worker_artifact(worker, row["elf"])
            with linked_for_deployment(profile, worker, guest_root, row, linked, Path("/")/member, log) as (edited, proof):
                need(files[path] == sha(edited), "installed ELF differs from the proved CMake edit: " + name)
            report["cmake_install_rpath"] = proof
        else:
            need(files[path] == row["output_sha256"], "installed ELF differs from final install link: " + name)
        results[name] = report
    need(len(results) == len(files), "unbound pre-strip install receipt")
    return results


def build_command(profile, site, out, stage, style):
    spec = Path(profile["spec"])
    return ["gbs", "-c", str(out/"gbs.conf"), "build", "-A", profile["architecture"], "-B", str(out/"GBS-ROOT"),
            "--spec", spec.name, "--packaging-dir", str(spec.parent), "--threads", "1", "--include-all",
            "--extra-packs", "python3,compiler-rt" if stage == "temporal" else "python3",
            "--skip-conf-repos", "-R", str(site["offline_repo"]), "-D", str(site["buildconf"]), *style]


def recheck_baseline(profile, site, built, out, head):
    """Apply all Baseline checks to the same completed GBS output after a verifier repair."""
    from base64 import b64decode
    from io import BytesIO
    import tarfile
    from tempfile import TemporaryDirectory

    command = read(built/"build-command.json")
    spec = Path(profile["spec"])
    source = Path(site["source"])
    checkout = built/"source"
    git = ["git", "-C", str(checkout)]
    need(command["source_commit"] == head == subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
         and subprocess.check_output([*git, "status", "--porcelain"], text=True).splitlines() == [" M "+str(spec)]
         and artifact(built, command["product_spec"]) == source/spec
         and artifact(built, command["staged_spec"]) == checkout/spec, "retained Baseline source differs")
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        pristine = root/spec.name
        pristine.write_bytes((source/spec).read_bytes())
        stage_spec(pristine, profile)
        need(pristine.read_bytes() == (checkout/spec).read_bytes(), "retained Baseline staging differs")
        config, _ = prepare_config(Path(site["gbs_conf"]), root)
        need(config.read_text().replace(str(root), str(built)) == (built/"gbs.conf").read_text(),
             "retained Baseline GBS configuration differs")
    def macro_files(value):
        start, content = value.split(" && echo ", 1)
        payload, end = content.split(" | base64 -d ", 1)
        with tarfile.open(fileobj=BytesIO(b64decode(payload, validate=True)), mode="r:gz") as tar:
            files = {item.name: tar.extractfile(item).read() for item in tar}
        files["link.json"] = parse_json(files["link.json"])
        commands = files["env"].splitlines()
        aliases = [i for i, line in enumerate(commands) if line.startswith(b"ln -s ")]
        for i, line in zip(aliases, sorted(commands[i] for i in aliases)):
            commands[i] = line
        files["env"] = commands
        return start, end, files

    style = ["--style=tar"] if profile.get("source_members") else []
    prefix = build_command(profile, site, built, "baseline", style) + ["--define"]
    args = command["argv"]
    (key, macro), = macros(profile, site, "baseline", [], {})
    expected = macro_files(macro)
    need(args[:-1] == prefix and args[-1].startswith(key+" ")
         and macro_files(args[-1][len(key)+1:]) == expected,
         "retained Baseline invocation differs")
    log = built/"gbs.log"
    need("info: generated RPM packages can be found from local repo:" in log.read_text(errors="replace").splitlines(),
         "retained Baseline GBS completion missing")
    worker = built/"GBS-ROOT/local/BUILD-ROOTS"/("scratch." + profile["architecture"] + ".0")
    need(read(guest_file(worker, str(GUEST/"link.json"))) == expected[2]["link.json"],
         "retained Baseline wrapper configuration differs")
    write(out/"retained-build.json", {"command": descriptor(built/"build-command.json"), "gbs_log": descriptor(log)})
    return verify_built_stage(profile, site, built, out, "baseline", {}, None, head)


def build_stage(profile, site, out, stage, baseline=None, orders=None):
    from provenance import artifact
    orders = orders or {}
    objects = {obj for target in (baseline or {}).get("links", {}).values() for obj in target["objects"]}
    defines = macros(profile, site, stage, objects, orders)
    source = Path(site["source"]).resolve(strict=True)
    spec = source / profile["spec"]
    # A GBS source tree is a local input. Do not fetch Git objects or submodules.
    head = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True).strip()
    need(not subprocess.check_output(["git", "-C", source, "status", "--porcelain"]),
         "product source must match the selected Git revision")
    from bootstrap import build_slot, verify_freeze
    with build_slot(site, out) as observed:
        if "freeze" in site:
            verify_freeze(artifact(out, site["freeze"]))
        prepare_config(Path(site["gbs_conf"]), out)
        stage_src = out / "source"
        subprocess.run(["git", "clone", "-q", "--local", "--no-hardlinks", "--no-checkout", source, stage_src], check=True)
        subprocess.run(["git", "-C", stage_src, "checkout", "-q", "--detach", head], check=True)
        private_spec = stage_src / profile["spec"]
        stage_spec(private_spec, profile)
        root = out / "GBS-ROOT"
        from injection import source_style
        args = build_command(profile, site, out, stage, source_style(profile, stage_src, root, site["gbs_profile"]))
        for name, value in defines:
            args += ["--define", name + " " + value]
        write(out / "build-command.json", {"argv": list(map(str, args)), "source_commit": head,
                                           "product_spec": descriptor(spec), "staged_spec": descriptor(private_spec),
                                           "resource_admission": observed})
        with (out / "gbs.log").open("xb") as log:
            subprocess.run(args, cwd=stage_src, stdout=log, stderr=subprocess.STDOUT, check=True)
        return verify_built_stage(profile, site, out, out, stage, orders, baseline, head)


def verify_built_stage(profile, site, built, out, stage, orders, baseline, head):
    from bootstrap import verify_freeze
    from provenance import artifact
    root = built / "GBS-ROOT"
    arch = profile["architecture"]
    worker = root / f"local/BUILD-ROOTS/scratch.{arch}.0"
    if "freeze" in site:
        from bootstrap import installed_ids, RPM_ID
        lock = verify_freeze(artifact(out, site["freeze"]))
        expected = set(lock["inventory"])
        supplied = {subprocess.check_output(rpm_args("-qp", "--qf", RPM_ID, artifact(out, row)),
                                            text=True).strip() for row in lock.get("extra", {}).values()}
        actual = set(installed_ids(worker))
        need(expected <= actual <= expected | supplied, "stage guest differs from frozen RPM closure")
    if stage == "temporal":
        runtime = site["compiler_rt"]
        need(sha(guest_file(worker, runtime["guest_path"])) == runtime["archive_sha256"],
             "actual profile runtime differs from approved archive")
    ev = guest_file(worker, str(EVIDENCE))
    if site.get("source_date_epoch"):
        from toolchain import pinned_compile_records
        pinned_compile_records(worker, site, stage)
    links = [read(path) for path in sorted(ev.glob("*.json"))]
    need(links and all(r.get("exit") == 0 for r in links if r["soname"]), "missing successful target links")
    guest_orders = {name: GUEST / (name + ".order") for name in orders}
    selected = verify_link_targets(links, profile["targets"], Path(site["guest_build_root"]), guest_orders,
                                   install_relinks(profile))
    trace = "\n".join(shlex.join(r["actual_argv"]) for r in links)
    expected = {}
    if stage == "release":
        for name in orders:
            row = selected[name]
            expected[row["actual_argv"][row["actual_argv"].index("-o") + 1]] = (
                str(GUEST / (name + ".order")), name + ".map")
    scope = actual_order_scope(trace, expected)
    build_root = guest_file(worker, site["guest_build_root"])
    observed_outputs = {r["output"]: r.get("output_sha256")
                        for r in sorted(links, key=lambda row: row.get("phase") == "install") if r.get("exit") == 0}
    from build_id_gate import INJECTED, baseline_deviation, check_d, check_injection_scope, check_stage_injection, configuration_probe
    injected = check_injection_scope(profile, site, selected)
    probes = []
    for file in build_root.rglob("*"):
        if file.is_symlink() or not file.is_file():
            continue
        with file.open("rb") as stream:
            header = stream.read(18)
        if header.startswith(b"\x7fELF") and header[16:18] in (b"\x02\x00", b"\x03\x00"):
            relative = file.relative_to(build_root).as_posix()
            checksum = sha(file)
            if observed_outputs.get(relative) != checksum:
                probes.append(configuration_probe(relative, checksum, links))
    write(out/"configuration-probes.json", sorted(probes, key=lambda row: row["path"]))
    other_variants = {r["output"]: r["output_sha256"] for r in links
                      if r["soname"] and not r["selected"]}
    if stage == "release":
        need(other_variants == baseline["other_variants"], "unselected variant changed")

    records = {}
    for path in sorted((ev / "compile").glob("*/record.json")):
        bind_compile_record(records, worker, read(path), bool(install_relinks(profile)))
    rpms = sorted((root / "local/repos").glob(f"*/{arch}/RPMS/*.rpm"))
    payload, used = product_root(site, worker, out, rpms, selected)
    log = (built / "gbs.log").read_text(errors="replace")
    installed_links = installed_payload_receipt(profile, ev, selected, log, worker, site["guest_build_root"])
    actual_order_scope(native_order_log(log, selected), expected)
    need(not re.search(r"warning:.*(?:symbol.ordering|duplicate ordered symbol|unable to order)", log, re.I),
         "unadmitted orderfile diagnostic")
    result = {}
    bindings = out / "bindings"
    bindings.mkdir()
    for name, row in selected.items():
        rel = Path(row["output"])
        sr = Path(site["guest_build_root"]) / rel.parts[0]
        side, objects, marked = build_side(worker, row, {"soname": name, "source_root": str(sr)}, records, arch, bindings)
        need((stage in ("entry", "temporal") and set(marked) == set(objects)) or
             (stage in ("baseline", "release") and not marked), "target instrumentation scope differs")
        linked = Path(side["elf"]["path"])
        install = Path(installed_path(profile, site, name))
        actual = guest_file(payload, str(install))
        if arch == "armv7l":
            prover = (meson_runpath_prover(worker, site["guest_build_root"], row, linked)
                      if profile["build_system"] == "meson" else None)
            with linked_for_deployment(profile, worker, site["guest_build_root"], row,
                                       linked, install, log) as (reference, edit):
                proof = deployment_sections(reference, actual, log, prove_origin=prover, **{**deployment_config(site, profile),
                                        "libdir": str(install.parent.relative_to("/"))},
                                        packaged_filename=(linked.name + ".extension-kdbus"
                                                           if row["variant"] == "kdbus" else linked.name))
            if edit:
                need(proof["dynamic"]["status"] == "BYTE_IDENTICAL", "CMake edit combined with a second deployment rewrite")
                proof["cmake_install_rpath"] = edit
            if baseline and requires_edit(profile, name):
                require_same_edit(baseline["links"][name]["deployment"].get("cmake_install_rpath"), edit)
            from elf_inventory import bound_arm_attributes
            proof["arm_attributes"] = bound_arm_attributes(linked, actual, row["output_sha256"],
                                                            Path(os.environ["ORDERFILE_READELF"]))
        else:
            need(sha(linked) == sha(actual), "AArch64 strip/deployment proof NOT_VALIDATED")
            proof = {"status": "PASS", "link_build_id": side["build_id"], "packaged_build_id": side["build_id"]}
        result[name] = {"variant": row["variant"], "side": side, "objects": objects, "deployment": proof,
                        "elf": side["elf"], "packaged_elf": descriptor(actual), "deviations": row["deviations"]}
        if name in installed_links:
            result[name]["cmake_install_link"] = installed_links[name]
        need((INJECTED in row["deviations"]) == (name in injected), "native Build ID injection scope differs")
        if name in injected:
            result[name]["build_id_injection"] = check_d(
                row, proof["link_build_id"], proof["packaged_build_id"])
    build = {"status": "PASS", "stage": stage, "worker": str(worker), "payload": str(payload),
            "rpms": used, "scope": scope, "other_variants": other_variants, "links": result, "source": head,
            "config_sha256": sha(Path(site["gbs_conf"])), "gbs_log": descriptor(built / "gbs.log")}
    if stage == "baseline":
        if injected:
            build["build_id_deviation"] = baseline_deviation(site, selected, result, out)
            need(build["build_id_deviation"].keys() == injected, "missing injected Baseline proofs")
    else:
        check_stage_injection(baseline or {}, build)
        if injected:
            write(out/"product-build-id-stage.json", {name: result[name]["build_id_injection"] for name in sorted(injected)})
    return build
