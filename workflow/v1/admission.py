"""Read admission evidence from a product build and the selected offline host."""
from configparser import ConfigParser
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess

from arm_gate import arm_attributes
from elf_inventory import bound_arm_attributes, meson_installed_source, meson_runpath_prover, soname
from deployment import deployment_sections, unidentified_stock_pair
from cmake_deployment import linked_for_deployment, requires_edit
from resources import preflight_resources
from identity import ELF, image
from native_link import driver_args, require_no_icf
from profile import document, match_target
from rpm_temp import rpm_args
from provenance import need, sha

ROLES = {"lld": "LLD", "llvm_profdata": "PROFDATA", "objdump": "OBJDUMP", "clang": "CLANG",
         "readelf": "READELF", "qemu": "QEMU"}



def settings():
    site = document(Path(os.environ["ORDERFILE_SITE"]))
    for key in ("source", "stock_worker", "installed_root", "stock_log", "assets"):
        site[key] = os.environ.get("ORDERFILE_" + key.upper(), site.get(key))
    if "rpm_tmpdir" in site:
        os.environ["ORDERFILE_RPM_TMPDIR"] = site["rpm_tmpdir"]
    site["assets"] = site["assets"] or str(Path(__file__).resolve().parents[2])
    return site


def required_roles(route,profile):
    roles = ["lld","readelf"]
    if route in ("both","temporal"):
        roles.extend(("clang","llvm_profdata"))
    if route in ("both","entry"):
        roles.append("objdump")
    if profile["architecture"] in ("armv7l", "aarch64") or profile["collection"] == "qemu-user":
        roles.append("qemu")
    return roles


def tool(site, role):
    env = ROLES[role]
    path = Path(os.environ["ORDERFILE_" + env]).absolute()
    need(path.is_file() and os.access(path, os.X_OK), f"missing {role} executable")
    expected = site["tools"][role]
    need(sha(path) == expected["sha256"], f"{role} SHA256 differs from site lock")
    try:
        result = subprocess.run([path, "--version"], text=True, capture_output=True, timeout=30)
    except OSError as error:
        raise ValueError(f"{role} ({path.name}) could not execute: {error.strerror}") from error
    output = result.stdout + result.stderr
    missing = re.search(r"(?:loading shared libraries:\s*|loading shared library\s+)([^:\s]+)", output, re.I)
    need(result.returncode == 0,
         f"{role} ({path.name}) exit {result.returncode}: "
         + (f"missing runtime library {missing[1]}" if missing else output.strip()))
    version = expected["version"]
    need(version and re.search(r"(?<![\w.])" + re.escape(version) + r"(?![\w.])", output),
         f"{role} version differs")
    if role == "lld":
        need(re.search(r"\bLLD\b", output), "linker is not LLD")
    if role == "clang":
        need("clang version" in output.lower(), "compiler is not Clang")
    return str(path)


def guest_file(worker, path):
    path = Path(path)
    need(path.is_absolute() and ".." not in path.parts, "invalid guest path")
    # Resolve absolute guest symlinks inside the worker.
    relative = path.relative_to("/")
    for _ in range(40):
        current = worker
        for idx, part in enumerate(relative.parts):
            current = current / part
            if current.is_symlink():
                target = current.readlink()
                base = Path("/") if target.is_absolute() else Path("/") / current.parent.relative_to(worker)
                relative = Path(os.path.normpath(base / target / Path(*relative.parts[idx+1:]))).relative_to("/")
                break
        else:
            return current
    raise ValueError("guest symlink loop")


def deployment_config(site, profile):
    return {"package": profile["package"], "rpm_arch": site["rpm_arch"],
            "libdir": site["libdir"], "build_directories": site.get("runpath_dirs", [])}


def variants(profile, site, worker, installed, log):
    tree = guest_file(worker, site["guest_build_root"])
    results = {}
    names = {target["soname"] for target in profile["targets"]}
    inventory = {name: set() for name in names}
    for candidate in tree.rglob("*"):
        if candidate.is_symlink() or not candidate.is_file():
            continue
        identifier = soname(candidate)
        if identifier in names:
            label = str(candidate.relative_to(tree))
            matched, variant, _ = match_target(profile["targets"], label)
            need(matched == identifier and variant not in inventory[identifier],
                 "undeclared or duplicate build variant: " + label)
            inventory[identifier].add(variant)
    for target in profile["targets"]:
        name = target["soname"]
        install = Path(target.get("install_path", str(Path(site["libdir"]) / name)))
        actual = guest_file(installed, "/" + str(install))
        need(actual.is_file(), f"installed provider missing: {name}")
        readelf = os.environ["ORDERFILE_READELF"]
        arch = profile["architecture"]
        bid = image(actual, 3, arch)[0]
        dynamic = subprocess.check_output([readelf, "-d", actual], text=True)
        need(re.findall(r"\(SONAME\).*?\[(.*?)\]", dynamic) == [name], "installed ELF SONAME differs")
        matches, seen, deployments = [], {}, {}
        for variant in target["variants"]:
            files = [p for p in tree.glob(variant["output"]) if p.is_file() and not p.is_symlink()]
            if not files:
                continue
            need(len(files) == 1, f"ambiguous output rule for {name}")
            path, = files
            label = str(path.relative_to(tree))
            need(match_target(profile["targets"], label)[:2] == (name, variant["name"]), "variant conflict")
            seen[variant["name"]] = label
            if sha(path) == sha(actual) and not requires_edit(profile, name):
                matches.append(variant["name"])
            elif arch == "armv7l":
                try:
                    row = site.get("observed_links", {}).get(name, {})
                    prover = (meson_runpath_prover(worker, site["guest_build_root"], row, path)
                              if profile["build_system"] == "meson" and row.get("output") == label else None)
                    with linked_for_deployment(profile, worker, site["guest_build_root"],
                                               {**row, "soname": name}, path, Path("/")/install, log) as (reference, edit):
                        if bid is None:
                            proof = unidentified_stock_pair(reference, actual, site.get("runpath_dirs", []), prover)
                        else:
                            proof = deployment_sections(reference, actual, log, prove_origin=prover,
                                            **{**deployment_config(site, profile), "libdir": str(install.parent)},
                                            packaged_filename=(path.name + ".extension-kdbus"
                                                               if variant["name"] == "kdbus" else path.name))
                    if edit:
                        need(proof is None or proof.get("dynamic", {}).get("status") == "BYTE_IDENTICAL",
                             "CMake edit combined with a second deployment rewrite")
                        proof = {**(proof or {}), "cmake_install_rpath": edit}
                    deployments[variant["name"]] = proof
                except ValueError:
                    continue
                matches.append(variant["name"])
        if len(seen) > 1 and profile["build_system"] == "meson" and bid:
            origin = meson_installed_source(actual, seen, log, str(install.parent))
            matches = [v for v in matches if v == origin]
        need(matches == [target["installed_variant"]], f"cannot bind installed variant for {name}")
        linked = tree / seen[matches[0]]
        attributes = None
        if arch == "armv7l":
            attributes = bound_arm_attributes(linked, actual, site["observed_links"][name]["output_sha256"], Path(readelf))
        elf = ELF(linked)
        try:
            need(any(s.name == ".symtab" for s in elf.sections), "pre-strip symbol table unavailable")
            local = {}
            tu = None
            for sym in elf.symbols():
                if sym.type == 4:
                    tu = sym.name
                if sym.type == 2 and sym.binding == 0 and sym.section and sym.size:
                    local.setdefault(sym.name, set()).add(tu)
            duplicate = sum(len(owners) > 1 for owners in local.values())
        finally:
            elf.data.close()
        results[name] = {"variant": matches[0], "outputs": seen, "installed_sha256": sha(actual),
                         "build_id": bid, "build_id_injection": not bool(bid),
                         "deployment": deployments.get(matches[0]),
                         "attributes": attributes, "cross_tu_static_spellings": duplicate}
    return results


def product_flags(site):
    worker = Path(site["stock_worker"]).resolve(strict=True)
    tree = guest_file(worker, site["guest_build_root"])
    compiles = []
    for p in tree.rglob("compile_commands.json"):
        compiles.extend(row.get("arguments") or shlex.split(row["command"]) for row in document(p))
    log = Path(site["stock_log"]).read_text(errors="replace")
    if not compiles:
        for line in log.splitlines():
            if " -c " in line and " -o " in line:
                compiles.append(shlex.split(line))
    need(compiles, "stock compile command evidence missing")
    for argv in compiles:
        need(not any(a.startswith(("@", "-flto", "-fthinlto")) for a in argv), "LTO or opaque compiler response")
    need(not re.search(r"(?<!\S)-flto(?:[=\s]|$)", log), "LTO in product build log")
    need(re.search(r"find-debuginfo\.sh|(?:^|\s)(?:\S*[-/])?strip\s", log, re.M),
         "strip method unavailable in RPM build log")
    if site.get("observed_links"):
        from injection import EVIDENCE
        from release_validator import archive_inputs, response_policy
        from bootstrap import verify_observation
        from build_id_gate import check_injection_scope
        check_injection_scope(profile, site, site["observed_links"])
        outputs = []
        for name, row in site["observed_links"].items():
            verify_observation(row)
            captured = Path(site["evidence_dir"]) / name / "link.tar"
            _, argv, members = archive_inputs(captured)
            require_no_icf(argv)
            response_policy([a for a in argv if a not in ("--icf=none","--call-graph-profile-sort=none")], "captured-defaults")
            need(sha(tree / row["output"]) == row["output_sha256"], "observed product ELF changed")
            outputs.append(row["output"])
        return {"outputs": outputs, "closures": len(outputs), "compile_commands": len(compiles)}
    closures = list(tree.rglob("*.reproduce.tar"))
    from release_validator import archive_inputs, response_policy
    need(closures, "product native LLD reproduce evidence missing")
    outputs = set()
    from native_link import take_option
    for closure in closures:
        _, args, members = archive_inputs(closure)
        require_no_icf(args)
        configured = [a for a in args if a in ("--icf=none", "--call-graph-profile-sort=none")]
        response_policy([a for a in args if a not in configured], "captured-defaults")
        need(not any("plugin-opt" in a and "lto" in a for a in args), "LTO in native closure")
        names, _ = take_option(args, "-o")
        need(len(names) == 1 and ".." not in Path(names[0]).parts, "unbound native link output")
        # LLD retains just the basename in response.txt for relative -o. Bind
        # the archive to its sibling output and check its original object bytes.
        sibling = closure.parent / Path(names[0]).name
        need(sibling.is_file(), "missing original ELF beside native reproduce archive")
        guest_parent = Path(site["guest_build_root"]) / sibling.parent.relative_to(tree)
        prefix = str(guest_parent).lstrip("/") + "/"
        local = [key for key in members if key.startswith(prefix) and key.endswith(".o")]
        need(local and all(sha(guest_file(worker, "/" + key)) == members[key] for key in local),
             "native closure has no verified object in selected variant directory")
        outputs.add(str(sibling.relative_to(tree)))
    return {"compile_commands": len(compiles), "closures": len(closures), "outputs": sorted(outputs)}


def check_site(profile, site, scratch, route):
    checks, failures = {}, {}
    if "site_error" in site:
        failures["site_config"] = site["site_error"]
    def check(key, action):
        try:
            checks[key] = action()
        except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
            failures[key] = str(error)
    check("resources", lambda: preflight_resources(site, scratch))
    for role in required_roles(route,profile):
        check(role, lambda role=role: tool(site, role))
    def build_host():
        for name in ("gbs", "bwrap", "rpm", "rpm2cpio", "cpio"):
            need(shutil.which(name), f"missing {name}")
        paths = [Path(v).resolve(strict=True) for v in site["locks"]]
        need(len(paths) == 2 and paths[0] != paths[1], "two ordered shared locks required")
        conf = ConfigParser(interpolation=None)
        conf.read(Path(site["gbs_conf"]))
        selected = conf["general"]["profile"]
        need(selected == site["gbs_profile"] and selected in conf, "GBS profile differs")
        need(site["architecture"] == profile["architecture"], "product architecture differs")
        need((Path(site["offline_repo"]) / "repodata/repomd.xml").is_file()
             and Path(site["buildconf"]).is_file(), "offline repository or buildconf unavailable")
        for record in [site["guest_lld"], *site["guest_compilers"].values()]:
            need(sha(guest_file(Path(site["stock_worker"]), record["path"])) == record["sha256"],
                 "product tool SHA256 differs")
        from toolchain import route_reasons, tool_version
        from guest_tool import run_guest_tool
        observed = site["toolchain"]
        for label, binary in (("linker", site["guest_lld"]), ("compiler", site["guest_compilers"]["cc"])):
            output, execution = run_guest_tool(Path(site["stock_worker"]), site, [binary["path"], "--version"],
                                               checksum=binary["sha256"])
            actual = tool_version(output)
            need(binary["version"] == actual == observed[label], label+" version differs from bootstrap")
            checks["guest_" + label + "_execution"] = execution
        routes = route_reasons(observed,site)
        checks["route_reasons"] = routes
        for selected_route in routes if route == "both" else [route]:
            need(not routes[selected_route], selected_route+" "+str(routes[selected_route]))
        return {"profile": selected, "buildconf": {"path": site["buildconf"], "sha256": sha(Path(site["buildconf"]))},
                "metadata": {"path": str(Path(site["offline_repo"])/"repodata/repomd.xml"),
                             "sha256": sha(Path(site["offline_repo"])/"repodata/repomd.xml")}}
    check("gbs", build_host)
    if route in ("both", "temporal"):
        def runtime():
            from build import extract_rpm
            from tempfile import TemporaryDirectory
            record = site["compiler_rt"]
            rpm = Path(record["rpm"]).resolve(strict=True)
            need(sha(rpm) == record["rpm_sha256"], "compiler-rt RPM SHA256 differs")
            fields = subprocess.check_output(rpm_args("-qp", "--qf", "%{NAME} %{VERSION} %{ARCH}", rpm), text=True)
            need(fields.split() == ["compiler-rt", site["toolchain"]["compiler"], profile["architecture"]], "compiler-rt identity differs")
            with TemporaryDirectory(dir=scratch) as tmp:
                extract_rpm(rpm, Path(tmp))
                need(sha(guest_file(Path(tmp), record["guest_path"])) == record["archive_sha256"],
                     "compiler-rt archive differs")
            return {"path": str(rpm), "sha256": sha(rpm)}
        check("compiler_rt", runtime)

    def sources():
        source = Path(site["source"]).resolve(strict=True)
        spec = source / profile["spec"]
        need(spec.resolve().is_relative_to(source) and spec.is_file(), "package spec unavailable")
        git = ["git", "-C", source]
        need(not subprocess.check_output([*git, "status", "--porcelain"]), "source checkout is dirty")
        return {"spec": {"path": str(spec), "sha256": sha(spec)},
                "head": subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()}
    check("spec", sources)
    if "source_rpm_sha256" in profile:
        from bootstrap import check_source
        check("snapshot_source",lambda:check_source(profile,Path(site["source"]).resolve(strict=True)))
    check("compile_and_link", lambda: product_flags(site))
    check("variants", lambda: variants(profile, site, Path(site["stock_worker"]).resolve(strict=True),
                                       Path(site["installed_root"]).resolve(strict=True),
                                       Path(site["stock_log"]).read_text(errors="replace")))
    if "variants" in checks and "compile_and_link" in checks:
        outputs = checks["compile_and_link"]["outputs"]
        for name, row in checks["variants"].items():
            if row["outputs"][row["variant"]] not in outputs:
                failures["closure_" + name] = "product closure does not cover selected variant"
    def inputs():
        assets = Path(site["assets"]).resolve(strict=True)
        for scene in [*profile["workloads"].values(), profile.get("workload_setup", {"inputs": []})]:
            for row in scene["inputs"]:
                path = (assets / row["path"]).resolve(strict=True)
                need(path.is_relative_to(assets) and sha(path) == row["sha256"], "workload input differs")
        return True
    check("workload_inputs", inputs)
    if profile["collection"] == "device-sdb":
        def device_inputs():
            stock = site["device_stock"]
            need(stock["coverage"] == "M0_STOCK_APPS_OBSERVED" and len(stock["apps"]) == 2,
                 "device stock app evidence missing")
            need(stock["elf_sha256"].keys() == {t["soname"] for t in profile["targets"]}
                 and all(re.fullmatch(r"[0-9a-f]{64}", h) for h in stock["elf_sha256"].values()),
                 "device stock ELF evidence incomplete")
            from provenance import artifact
            for app in stock["apps"]:
                artifact(Path(site["assets"]), app["evidence"])
            need(site["device_capture_receipts"].keys() == {"entry", "temporal"},
                 "device collection receipts are not configured")
            return stock
        check("device_stock", device_inputs)
    return {"status": "NO-GO" if failures else "PASS", "checks": checks, "reasons": failures,
            "routes": ["entry", "temporal"] if route == "both" else [route]}
