"""Exact evidence for the product Build ID injection deviation."""
from pathlib import Path, PurePosixPath
import re
import subprocess
import zlib

from identity import ELF
from provenance import artifact, descriptor, need, read, sha, write

INJECTED = "PRODUCT_BUILD_ID_INJECTED"
OPTION = "--build-id=sha1"
NOTE = ".note.gnu.build-id"
NAMING_DEBUGLINK_ONLY = "NAMING_DEBUGLINK_ONLY"


def stock_references(profile, site):
    local, configured = profile.get("product_build_id_stock", {}), site.get("product_build_id_stock", {})
    need(all(local[name] == configured[name] for name in local.keys() & configured.keys()),
         "conflicting stock Build ID receipts")
    targets = {t["soname"] for t in profile["targets"]}
    return {name: ref for name, ref in {**local, **configured}.items() if name in targets}


def no_build_id_stock(profile, site):
    result = {}
    for name, ref in stock_references(profile, site).items():
        need("build_id" in ref and ref["build_id"] is None, "stock must attest an absent Build ID")
        elf = artifact(Path(site.get("assets") or "."), ref["packaged"])
        need(not build_id(elf), f"stock ELF already has a Build ID: {name}")
        known = site.get("device_stock", {}).get("elf_sha256", {})
        need(name not in known or known[name] == sha(elf), "stock ELF receipt differs from installed stock evidence")
        result[name] = sha(elf)
    return result


def check_injection_scope(profile, site, selected):
    from native_link import build_id_args

    pinned = no_build_id_stock(profile, site)
    required = {name for name, row in selected.items()
                if build_id_args(row["argv"], stock_sha256=pinned.get(name))[1]}
    need(required == pinned.keys(), "stock no-Build-ID receipts differ from selected linker injection scope")
    return required


def configuration_probe(relative, checksum, links):
    """Recognize a copied CMake probe by its location and unique captured bytes."""
    path = PurePosixPath(relative)
    matches = [
        row for row in links
        if row.get("exit") == 0 and row.get("output_sha256") == checksum
    ]
    need(not path.is_absolute() and ".." not in path.parts and "CMakeFiles" in path.parts[:-1]
         and len(matches) == 1 and not matches[0].get("selected")
         and re.fullmatch(r"(?:[^/]+/)*CMakeFiles/CMakeScratch/TryCompile-[A-Za-z0-9_-]+/cmTC_[A-Za-z0-9_]+",
                          matches[0]["output"]),
         "native ELF missing from verified linker scope: " + path.name)
    return {"path": relative, "classification": "configuration-probe",
            "linked_output": matches[0]["output"], "sha256": checksum}


def build_id(path):
    elf = ELF(Path(path))
    try:
        return elf.build_id
    finally:
        elf.data.close()


def check_a(stock_rpm, ordinary_pre_strip, ordinary_rpm):
    values = {
        "stock_packaged_sha256": sha(stock_rpm),
        "ordinary_pre_strip_sha256": sha(ordinary_pre_strip),
        "ordinary_packaged_sha256": sha(ordinary_rpm),
    }
    exact_packaged = values["stock_packaged_sha256"] == values["ordinary_packaged_sha256"]
    return {**values, "packaged_exact": exact_packaged, "status": "PASS" if exact_packaged else "FAIL"}


def debuglink_crc_field(path):
    image = ELF(path)
    try:
        layout = [(s.name, s.size, s.address) for s in image.sections]
        debug = [s for s in image.sections if s.name == ".gnu_debuglink"]
        need(len(debug) == 1 and debug[0].kind == 1, "expected one GNU debuglink section")
        section = debug[0]
        contents = image.slice(section.offset, section.size)
        name, sep, _ = contents.partition(b"\0")
        offset = (len(name) + 4) & ~3
        need(sep and re.fullmatch(rb"[A-Za-z0-9_.+-]+", name)
             and len(contents) == offset + 4 and not any(contents[len(name):offset]),
             "invalid GNU debuglink name, padding or CRC field")
        crc = int.from_bytes(contents[offset:offset+4], "little" if image.endian == "<" else "big")
        return layout, name.decode("ascii"), section.offset + offset, crc
    finally:
        image.data.close()


def verify_debuglink_only(stock, packaged, debug_file):
    left_layout, left_name, left_offset, left_crc = debuglink_crc_field(stock)
    right_layout, right_name, right_offset, right_crc = debuglink_crc_field(packaged)
    need(left_layout == right_layout and left_name == right_name and left_offset == right_offset,
         "packaged section layout or GNU debuglink filename differs from stock")
    left, right = stock.read_bytes(), packaged.read_bytes()
    tail = right_offset + 4
    need(left_crc != right_crc and left[:right_offset] == right[:right_offset] and left[tail:] == right[tail:],
         "packaged bytes differ outside the GNU debuglink CRC or the CRC did not change")
    need(debug_file.name == right_name and zlib.crc32(debug_file.read_bytes()) == right_crc,
         "GNU debuglink CRC differs from the retained build debug file")
    return {"filename": right_name, "offset": right_offset, "stock_crc32": f"{left_crc:08x}",
            "ordinary_crc32": f"{right_crc:08x}"}


def require_two_relinks(root, replay, old_sha, new_sha):
    need(replay.get("status") == "PASS" and replay.get("removed") == OPTION
         and (replay.get("ordinary_sha256"), replay.get("baseline_sha256")) == (old_sha, new_sha)
         and all(replay.get(key, {}).get("status") == "PASS"
                 and sha(artifact(root, replay[key]["elf"])) == expected for key, expected in
                 (("with_build_id", new_sha), ("without_build_id", old_sha))),
         "same-package DSO lacks both byte-identical A closure relinks")
    return artifact(root, replay["closure"])


def naming_side_pin(root, side):
    return {key: sha(artifact(root, side[key])) for key in ("elf", "map", "closure")}


def verify_debug_package(root, name, witness, ordinary, debug_file):
    from rpm_temp import rpm_args

    inventory = read(artifact(root, witness["build_inventory"]))
    rpm = artifact(root, witness["debug_rpm"])
    rpm_pin = inventory["rpms"][rpm.name]
    target = inventory["targets"][name]
    need(rpm_pin["sha256"] == sha(rpm) and target["ordinary"]["sha256"] == sha(ordinary),
         "debug RPM and ordinary ELF are not from the same retained build")
    member = PurePosixPath(witness["debug_member"])
    need(member.is_absolute() and ".." not in member.parts and member.name == debug_file.name,
         "invalid retained debug RPM member")
    entries = subprocess.check_output(rpm_args("-qp", "--qf", r"[%{FILENAMES}\t%{FILEDIGESTS}\n]", rpm),
                                      text=True).splitlines()
    need([line for line in entries if line.split("\t", 1)[0] == str(member)] ==
         [str(member) + "\t" + sha(debug_file)], "retained debug file differs from its RPM payload")
    return descriptor(rpm)


def check_naming_a(root, name, stock, ordinary, packaged, ref, *, baseline_side=None):
    """Revalidate both fixed naming endpoints and admit only the debuglink CRC delta."""
    from naming_binding import verify_binding

    result = {**check_a(stock, ordinary, packaged), "type": NAMING_DEBUGLINK_ONLY, "status": "FAIL"}
    try:
        input_path = artifact(root, ref)
        base = input_path.parent
        evidence = read(input_path)
        plain, named = evidence["unnamed"], evidence["named"]
        before, after = plain["side"], named["side"]
        ordinary_plain = artifact(base, plain["ordinary"])
        plain_rpm = artifact(base, plain["ordinary_packaged"])
        exact = check_a(stock, ordinary_plain, plain_rpm)
        need(exact["status"] == "PASS", "unnamed ordinary packaged ELF differs from stock")
        need(sha(artifact(base, named["ordinary_packaged"])) == sha(packaged),
             "named packaged ELF differs from the admitted ordinary build")
        naming = verify_binding(base, evidence["naming"], name, after)
        sides = read(naming)["native"][name]
        named_identity = naming_side_pin(base, after)
        for phase, witness, side, ordinary_elf in (
                ("before", plain, before, ordinary_plain), ("after", named, after, ordinary)):
            pins = naming_side_pin(base, side)
            need(pins == naming_side_pin(naming.parent, sides[phase]),
                 f"naming proof {phase} differs from build ELF, Map or closure")
            relink = artifact(base, witness["relink"])
            archived = require_two_relinks(relink.parent, read(relink), sha(ordinary_elf), pins["elf"])
            need(sha(archived) == pins["closure"], "naming endpoint differs from the proved relink closure")
        if baseline_side is not None:
            need(named_identity == naming_side_pin(root, baseline_side),
                 "naming proof does not bind the actual Baseline ELF, Map and closure")
        debug_file = artifact(base, named["debug_file"])
        checked = verify_debuglink_only(stock, packaged, debug_file)
        debug_rpm = verify_debug_package(base, name, named, ordinary, debug_file)
        return {**result, "status": "PASS", "unnamed_a": exact, "named_side_sha256": named_identity,
                "debug_file": descriptor(debug_file), "debug_rpm": debug_rpm, "debuglink": checked,
                "evidence": descriptor(input_path)}
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        return {**result, "reason": str(error)}


def without_side_outputs(args):
    remaining = []
    words = iter(args)
    for word in words:
        if word == "-Map":
            path = next(words, None)
            need(path and not path.startswith("-"), "missing Map side output path")
        elif not (word.startswith(("-Map=", "--dependency-file=")) and word.split("=", 1)[1]):
            remaining.append(word)
    return remaining


class InjectionCycle(ValueError):
    pass


class NonDeterministicBuildId(ValueError):
    pass


def check_b(ordinary_args, baseline_args, ordinary_inputs, baseline_inputs, *, prove_sibling=None):
    ordinary_args, baseline_args = map(without_side_outputs, (ordinary_args, baseline_args))
    # Keep ordering and every product option after removing the two side outputs.
    exact_argv = (bool(ordinary_args) and OPTION not in ordinary_args
                  and tuple(baseline_args) == (*ordinary_args, OPTION))
    def valid(values):
        return isinstance(values, dict) and all(isinstance(p, str) and p and not PurePosixPath(p).is_absolute()
                 and str(PurePosixPath(p)) == p and ".." not in PurePosixPath(p).parts
                 and isinstance(v, str) and re.fullmatch(r"[a-f0-9]{64}", v)
                 for p, v in values.items())

    left = ordinary_inputs if valid(ordinary_inputs) else {}
    right = baseline_inputs if valid(baseline_inputs) else {}
    changed = sorted(p for p in left.keys() & right.keys() if left[p] != right[p])
    exceptions, rejected = [], {}
    if prove_sibling is not None and exact_argv and left.keys() == right.keys():
        for path in changed:
            try:
                exceptions.append(prove_sibling(path, left[path], right[path]))
            except (InjectionCycle, NonDeterministicBuildId):
                raise
            except (ValueError, OSError, KeyError) as error:
                rejected[path] = str(error)
    exact_inputs = bool(left) and left == right
    approved_inputs = exact_inputs or (left.keys() == right.keys() and bool(changed) and len(exceptions) == len(changed))
    return {"argv_exact": exact_argv, "inputs_exact": exact_inputs,
            "inputs_admitted": approved_inputs, "sibling_exceptions": exceptions, "rejected_inputs": rejected,
            "ordinary_only_inputs": sorted(left.keys() - right.keys()),
            "baseline_only_inputs": sorted(right.keys() - left.keys()),
            "changed_inputs": changed,
            "status": "PASS" if exact_argv and approved_inputs else "FAIL"}


def captured_runtime_paths(response, native):
    """LLD's reproducer may serialize an absolute RUNPATH without its leading slash."""
    from native_link import take_option

    result = list(response)
    evidence = {}
    for option in ("-rpath", "--rpath"):
        original, _ = take_option(native, option)
        recorded, _ = take_option(response, option)
        need(len(original) == len(recorded) and all(a == b or (a.startswith("/") and a[1:] == b)
             for a, b in zip(original, recorded)), "captured runtime path differs from native link receipt")
        values = iter(original)
        for i, token in enumerate(response):
            if token == option:
                result[i + 1] = next(values)
            elif token.startswith(option + "="):
                result[i] = option + "=" + next(values)
        if original:
            evidence[option] = {"native": original, "captured": recorded}
    return result, evidence


def prove_byte_relink(ordinary, baseline, archive, out, execute, *, native_argv=None):
    """Replay one locked A closure with the original and the disabled injection."""
    import tarfile
    from tempfile import TemporaryDirectory
    from native_link import take_option
    from release_validator import archive_inputs
    from replay import extract_closure

    pin = descriptor(archive)
    top, response, members = archive_inputs(archive)
    response, runtime_paths = captured_runtime_paths(response, native_argv if native_argv is not None else response)
    build_ids = [arg for arg in response if arg.startswith("--build-id")]
    need(build_ids == [OPTION] and not any(arg.startswith(("@", "--reproduce", "--dependency-file",
             "--symbol-ordering-file", "--why-extract", "--time-trace", "--irpgo-profile")) for arg in response),
         "unsafe or ambiguous A replay response")
    outputs, args = take_option(response, "-o")
    _, args = take_option(args, "-Map")
    _, args = take_option(args, "--Map")
    need(len(outputs) == 1, "A replay has no unique output")
    out.mkdir(parents=True, exist_ok=False)
    baseline_hash = sha(baseline)
    ordinary_hash = sha(ordinary)
    with TemporaryDirectory(dir=out) as tmp:
        root = Path(tmp)
        with tarfile.open(archive) as stream:
            extract_closure(stream, root/"captured")
        closure = root/"captured"/top
        def replay(name, flags, expected):
            product = root/(name + ".so")
            execution = execute(closure, flags, product)
            output = out/product.name
            product.rename(output)
            ref = descriptor(output)
            return {"status": "PASS" if ref["sha256"] == expected else "FAIL",
                    "elf": ref, "execution": execution}

        need(all(sha(closure/name) == expected for name, expected in members.items())
             and sha(archive) == pin["sha256"], "A closure changed during extraction")
        with_id = replay("with_build_id", args, baseline_hash)
        if with_id["status"] == "FAIL":
            again = replay("with_build_id_repeat", args, baseline_hash)
            if build_id(Path(with_id["elf"]["path"])) != build_id(Path(again["elf"]["path"])):
                raise NonDeterministicBuildId("Build ID is nondeterministic for identical locked link inputs")
        without_id = replay("without_build_id", [arg for arg in args if arg != OPTION], ordinary_hash)
        need(all(sha(closure/name) == expected for name, expected in members.items())
             and sha(archive) == pin["sha256"], "A closure changed during relinking")
    result = {"status": "PASS" if with_id["status"] == without_id["status"] == "PASS" else "FAIL",
              "closure": pin, "removed": OPTION, "runtime_paths": runtime_paths, "ordinary_sha256": ordinary_hash,
              "baseline_sha256": baseline_hash, "with_build_id": with_id, "without_build_id": without_id}
    write(out/"relink.json", result)
    return result


def relink_captured_sibling(root, side, ordinary, out, site):
    from guest_tool import run_guest_tool
    from native_map import worker_inputs

    baseline, _, worker, _, native, _ = worker_inputs(root, side)
    archive = artifact(root, side["closure"])

    def execute(closure, argv, product):
        guest = Path("/tmp/orderfile-relink")
        work = product.parent
        def guest_path(path):
            return str(guest / path.relative_to(work))
        output, evidence = run_guest_tool(
            worker, site, [native["linker"]["path"], *argv, "-o", guest_path(product)],
            cwd=guest_path(closure), mounts=("--bind", str(work), str(guest),
                                             "--ro-bind", str(closure), guest_path(closure)),
            checksum=native["linker"]["sha256"])
        (out/(product.stem + ".log")).write_text(output)
        return evidence

    return prove_byte_relink(ordinary, baseline, archive, out, execute, native_argv=native["actual_argv"])


def sibling_input(proof, path, old_sha, new_sha):
    from dso_interface import require_same_interface

    evidence = read(proof)
    need(evidence["deviation"] == INJECTED and evidence["output_in_closure"] == path
         and all(evidence[k]["status"] == "PASS" for k in ("a", "b", "c", "d")),
         "same-package Build ID injection proofs a–d are incomplete")
    ordinary = artifact(proof.parent, evidence["ordinary"])
    baseline = artifact(proof.parent, evidence["baseline"])
    need((sha(ordinary), sha(baseline)) == (old_sha, new_sha)
         and old_sha == evidence["a"]["ordinary_pre_strip_sha256"],
         "changed input digests do not match the sibling proof outputs")
    require_same_interface(ordinary, baseline, evidence["soname"])
    replay = evidence.get("byte_relink", {})
    require_two_relinks(proof.parent, replay, old_sha, new_sha)
    return {"path": path, "ordinary_sha256": old_sha, "baseline_sha256": new_sha,
            "soname": evidence["soname"], "proof": descriptor(proof)}


def prove_injection_graph(rows, compare_inputs, folder, *, relink=None):
    """Evaluate closures in producer order within one selected package run."""
    providers = {row["output_in_closure"]: name for name, row in rows.items()}
    need(len(providers) == len(rows), "ambiguous Build ID sibling output")
    proofs, pending, completed, edges = {}, set(), [], []

    def evaluate(name):
        if name in proofs:
            return proofs[name]
        if name in pending:
            raise InjectionCycle(f"cyclic Build ID sibling dependency: {name}")
        row = rows[name]
        pending.add(name)

        def prove(path, old_sha, new_sha):
            dependency = providers.get(path)
            need(dependency is not None, "changed input is outside selected same-package Build ID outputs")
            proof = evaluate(dependency)
            evidence = read(proof)
            need(all(evidence[key]["status"] == "PASS" for key in ("a", "b", "c", "d")),
                 "same-package Build ID injection proofs a–d are incomplete")
            result = sibling_input(proof, path, old_sha, new_sha)
            edges.append({"producer": dependency, "consumer": name, "path": path, "proof": descriptor(proof)})
            return result

        try:
            checked = {**row, "b": compare_inputs(name, prove)}
            path = folder/name/"build-id-proof.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            if checked["b"]["status"] == "PASS":
                if relink is not None:
                    checked["byte_relink"] = relink(name, path.parent/"byte-relink")
                replay = checked.get("byte_relink", {})
                checked["b"]["byte_relink"] = replay.get("status")
                checked["b"]["status"] = "PASS" if replay.get("status") == "PASS" else "FAIL"
            write(path, checked)
            proofs[name] = path
            completed.append({"target": name, "status": checked["b"]["status"]})
            return path
        finally:
            pending.remove(name)

    for name in rows:
        evaluate(name)
    write(folder/"dependency-order.json", {"decision_order": completed, "sibling_dependencies": edges})
    return {name: read(proofs[name]) for name in rows}



def elf_shape(path):
    elf = ELF(Path(path))
    try:
        need(any(section.name == ".symtab" for section in elf.sections),
             "Build ID deviation requires a pre-strip function symbol table")
        return {
            "sections": {section.name for section in elf.sections},
            "allocated": {section.name: section.size for section in elf.sections if section.flags & 2},
            "nobits": {section.name for section in elf.sections if section.kind == 8},
            "functions": {(sym.name, sym.size) for sym in elf.symbols()
                          if sym.type == 2 and 0 < sym.section < len(elf.sections) and sym.name},
        }
    finally:
        elf.data.close()


def check_c(ordinary, baseline):
    left, right = ordinary["allocated"], baseline["allocated"]
    new_sections = baseline["sections"] - ordinary["sections"]
    missing_sections = ordinary["sections"] - baseline["sections"]
    note_only = new_sections == {NOTE} and not missing_sections and NOTE in right
    sizes = {key: [left.get(key), right.get(key)] for key in sorted(left.keys() | right.keys())
             if key != NOTE and left.get(key) != right.get(key)}
    permitted = {}
    if ".relro_padding" in sizes and ".relro_padding" in ordinary["nobits"] & baseline["nobits"]:
        permitted[".relro_padding"] = sizes.pop(".relro_padding")
    functions_equal = bool(ordinary["functions"]) and ordinary["functions"] == baseline["functions"]
    return {"new_sections": sorted(new_sections), "missing_sections": sorted(missing_sections),
            "allocated_size_differences": sizes, "permitted_allocated_size_differences": permitted,
            "functions_exact": functions_equal,
            "status": "PASS" if note_only and not sizes and functions_equal else "FAIL"}


def check_d(record, linked_id, deployed_id):
    args = record["argv"]
    actual = record["actual_argv"]
    def settings(words):
        return [a for a in words if a.startswith("--build-id") or a == "--no-build-id"]

    approved = (
        record["deviations"] == [INJECTED]
        and re.fullmatch(r"[a-f0-9]{64}", record.get("stock_no_build_id_sha256", ""))
        and all(a in ("--no-build-id", "--build-id=none") for a in settings(args))
        and actual[:len(args) + 1] == [*args, OPTION]
        and settings(actual) == [*settings(args), OPTION]
        and all(re.fullmatch(r"[a-f0-9]{40}", value or "") for value in (linked_id, deployed_id))
    )
    return {"status": "PASS" if approved else "FAIL", "option": OPTION,
            "stock_sha256": record.get("stock_no_build_id_sha256"),
            "linked_build_id": linked_id, "deployed_build_id": deployed_id}


def check_stage_injection(base, built):
    """Require the same injection policy before collecting or validating Release."""
    references = base.get("build_id_deviation", {})
    actual = {name for name, link in built["links"].items() if INJECTED in link.get("deviations", ())}
    need(actual == references.keys(), "Build ID injection scope differs from admitted Baseline")
    for name, reference in references.items():
        need(all(reference[k]["status"] == "PASS" for k in ("a", "b", "c")),
             "Baseline Build ID deviation was not proved")
        if reference["a"].get("type") == NAMING_DEBUGLINK_ONLY:
            side = base["links"][name]["side"]
            need(reference["a"]["named_side_sha256"] == {key: side[key]["sha256"]
                 for key in ("elf", "map", "closure")}, "NAMING_DEBUGLINK_ONLY Baseline inputs differ")
        candidate = built["links"][name]["build_id_injection"]
        need(candidate["status"] == "PASS" and candidate["option"] == reference["baseline_policy"]["option"]
             and candidate["stock_sha256"] == reference["a"]["stock_packaged_sha256"],
             "PRODUCT_BUILD_ID_INJECTED d failed: " + name)


def ordinary_product_gate(profile, site, normal, worker, rpms, out):
    """Do not start observation or A when the already-built ordinary ELF fails (a)."""
    from admission import guest_file
    from bootstrap import elf_outputs
    from build import extract_rpm, installed_path
    from profile import match_target

    references = stock_references(profile, site)
    outputs = elf_outputs(profile, site, worker)
    candidates = {}
    for path, ref in outputs.items():
        name, _, selected = match_target(profile["targets"], path)
        if selected:
            need(name not in candidates, "ambiguous ordinary target ELF")
            candidates[name] = ref
    need(references.keys() <= candidates.keys(), "ordinary stock receipt names a missing target")
    payload = out/"ordinary-stock-probe"
    payload.mkdir(exist_ok=False)
    for rpm in rpms.values():
        extract_rpm(rpm, payload)
    result = {}
    for name, ref in sorted(references.items()):
        packaged = artifact(Path(site.get("assets") or "."), ref["packaged"])
        need(not build_id(packaged), "stock ELF already has a Build ID")
        ordinary_elf = artifact(normal, candidates[name])
        ordinary_package = guest_file(payload, installed_path(profile, site, name))
        from source_clock import timestamps
        naming = site.get("naming_debuglink_proofs", {}).get(name)
        checked = (check_naming_a(Path(site.get("assets") or "."), name, packaged,
                                  ordinary_elf, ordinary_package, naming)
                   if naming is not None else check_a(packaged, ordinary_elf, ordinary_package))
        checked["stock_timestamps"] = sorted(timestamps(packaged))
        checked["ordinary_timestamps"] = sorted(timestamps(ordinary_package))
        if checked["status"] == "FAIL":
            checked["section_differences"] = packaged_section_differences(packaged, ordinary_package)
        result[name] = {"deviation": INJECTED, "a": checked,
                        "ordinary": descriptor(ordinary_elf), "ordinary_packaged": descriptor(ordinary_package),
                        "b": {"status": "NOT_RUN"}, "c": {"status": "NOT_RUN"}, "d": {"status": "NOT_RUN"}}
    report = out/"product-build-id-ordinary.json"
    write(report, result)
    need(all(row.get("a", {"status": "PASS"})["status"] == "PASS" for row in result.values()),
         "PRODUCT_BUILD_ID_INJECTED a failed: stock or NAMING_DEBUGLINK_ONLY evidence differs; " + str(report))
    return descriptor(report)


def packaged_section_differences(stock, ordinary):
    from hashlib import sha256

    def sections(path):
        elf = ELF(Path(path))
        try:
            return {s.name: {"kind": s.kind, "size": s.size, "address": s.address,
                            "sha256": sha256(elf.slice(s.offset, s.size)).hexdigest() if s.kind != 8 else None}
                    for s in elf.sections if s.name}
        finally:
            elf.data.close()

    left, right = sections(stock), sections(ordinary)
    return {name: {"stock": left.get(name), "ordinary": right.get(name)}
            for name in sorted(left.keys() | right.keys()) if left.get(name) != right.get(name)}


def cmake_driver_link(worker, guest_root, relative, linker_sha, *, site):
    """Resolve the recorded ordinary CMake driver recipe to a native link without linking."""
    import shlex
    from subprocess import CalledProcessError
    from admission import guest_file
    from guest_tool import run_guest_tool
    from injection import GUEST
    from native_link import take_option

    source = guest_file(worker, guest_root)
    expected = Path(guest_root) / relative
    commands = []
    for script in source.rglob("CMakeFiles/*/link.txt"):
        cwd = Path(guest_root) / script.parents[2].relative_to(source)
        for line in script.read_text().splitlines():
            args = shlex.split(line)
            outputs, _ = take_option(args, "-o")
            if len(outputs) == 1 and (cwd / outputs[0]).as_posix() == expected.as_posix():
                commands.append((cwd, args))
    need(len(commands) == 1, "ordinary CMake link recipe is missing or ambiguous")
    cwd, args = commands[0]
    driver = Path(args[0])
    approved = {row["sha256"] for row in site["guest_compilers"].values()}
    env = {}
    if driver.is_relative_to(GUEST):
        config = read(guest_file(worker, GUEST/"link.json"))
        need(config["stage"] == "clock", "ordinary compiler wrapper is outside the clock-only stage")
        selected = config["compilers"][driver.name]
        driver = Path(selected["path"])
        need(sha(guest_file(worker, driver)) == selected["sha256"], "ordinary wrapped compiler differs")
        from source_clock import compiler_environment
        env = compiler_environment(config.get("source_date_epoch"), {}) or {}
    checksum = sha(guest_file(worker, driver))
    need(checksum in approved, "ordinary compiler is outside the approved site")
    try:
        recipe, execution = run_guest_tool(worker, site, [str(driver), *args[1:], "-###"],
                                           cwd=cwd, env=env, checksum=checksum)
    except CalledProcessError as error:
        raise ValueError("ordinary native driver plan failed") from error
    links = []
    for line in recipe.splitlines():
        if not line.strip().startswith('"'):
            continue
        row = shlex.split(line)
        if row and "-o" in row and "-cc1" not in row:
            links.append(row)
    need(len(links) == 1 and Path(links[0][0]).is_absolute()
         and sha(guest_file(worker, links[0][0])) == linker_sha,
         "ordinary native linker identity differs")
    return links[0][1:], execution


def link_inputs(archive):
    from hashlib import sha256
    import posixpath
    import shutil
    import tarfile
    from tempfile import TemporaryDirectory
    from release_validator import archive_inputs
    from replay import archive_index

    top, _, files = archive_inputs(archive)
    members = dict(files)
    with tarfile.open(archive) as stream, TemporaryDirectory() as temporary:
        local = Path(temporary)/"member.a"
        for path in files:
            need(str(PurePosixPath(path)) == path, "noncanonical LLD input path")
            with stream.extractfile(f"{top}/{path}") as source:
                magic = source.read(8)
                if magic not in (b"!<arch>\n", b"!<thin>\n"):
                    continue
                source.seek(0)
                with local.open("wb") as dest:
                    shutil.copyfileobj(source, dest)
            thin, archive_members = archive_index(local)
            with local.open("rb") as source:
                for name, ranges in archive_members.items():
                    for ordinal, (offset, length) in enumerate(ranges):
                        key = f"{path}({name})#{ordinal}"
                        need(key not in members, "duplicate canonical archive member")
                        if thin:
                            options = {posixpath.normpath(name).lstrip("/"),
                                       posixpath.normpath(posixpath.join(posixpath.dirname(path), name)).lstrip("/")} & files.keys()
                            need(len(options) == 1, "thin member is not uniquely captured in closure")
                            members[key] = files[options.pop()]
                        else:
                            source.seek(offset)
                            members[key] = sha256(source.read(length)).hexdigest()
    return members


def check_b_from_builds(ordinary_worker, guest_root, ordinary_capture, a_row, a_capture, *, site, prove_sibling=None):
    from difflib import SequenceMatcher
    from admission import guest_file

    ordinary_args, execution = cmake_driver_link(ordinary_worker, guest_root, a_row["output"],
                                               a_row["linker"]["sha256"], site=site)
    # The reproducer and Map operands are checked capture destinations. They are
    # not part of the product argument comparison.
    name = a_row["soname"]
    trace = ["-Map=" + name + ".map", "--reproduce=/tmp/common-orderfile-v1/evidence/" + name + "/link.tar"]
    expected = [*a_row["argv"], OPTION, *trace]
    if a_row["actual_argv"] != expected:
        return {"status": "FAIL", "reason": "Baseline native trace differs"}
    from release_validator import archive_inputs

    _, _, paths = archive_inputs(ordinary_capture)
    # Bootstrap proves that these captured observation inputs also exist, byte
    # for byte, in the ordinary worker. Refuse an unbound observation archive.
    need(all(sha(guest_file(ordinary_worker, "/" + path)) == checksum for path, checksum in paths.items() if path != "version.txt"),
         "ordinary input differs from the observed capture")
    a_args = a_row["actual_argv"][:-len(trace)]
    verdict = check_b(ordinary_args, a_args, link_inputs(ordinary_capture), link_inputs(a_capture),
                      prove_sibling=prove_sibling)
    verdict["driver_execution"] = execution
    verdict["argv_differences"] = [
        {"ordinary": ordinary_args[i:j], "baseline": a_args[k:l]}
        for op, i, j, k, l in SequenceMatcher(a=ordinary_args, b=a_args, autojunk=False).get_opcodes()
        if op != "equal"
    ]
    return verdict


def baseline_deviation(site, selected, result, folder):
    ordinary = read(artifact(folder, site["ordinary_build_id_gate"]))
    rows = {}
    for name, entry in ordinary.items():
        if entry.get("status") == "NOT_APPLICABLE":
            continue
        link = result[name]
        old = artifact(folder, entry["ordinary"])
        new = artifact(folder, link["side"]["elf"])
        d = link["build_id_injection"]
        need(d["stock_sha256"] == entry["a"]["stock_packaged_sha256"],
             "Baseline injected without the (a) stock receipt")
        if entry["a"].get("type") == NAMING_DEBUGLINK_ONLY:
            need(entry["a"]["named_side_sha256"] == naming_side_pin(folder, link["side"]),
                 "NAMING_DEBUGLINK_ONLY differs from actual Baseline")
        rows[name] = {
            "soname": name, "deviation": INJECTED, "a": entry["a"], "baseline_policy": d,
            "c": check_c(elf_shape(old), elf_shape(new)), "d": {**d, "stages": {"baseline": d}},
            "ordinary": descriptor(old), "baseline": descriptor(new),
            "output_in_closure": (PurePosixPath(site["guest_build_root"])/selected[name]["output"]).as_posix().lstrip("/"),
        }

    def compare(name, prove):
        try:
            return check_b_from_builds(
                Path(site["ordinary_worker"]), site["guest_build_root"],
                Path(site["evidence_dir"])/name/"link.tar", selected[name],
                artifact(folder, result[name]["side"]["closure"]), site=site, prove_sibling=prove)
        except (InjectionCycle, NonDeterministicBuildId):
            raise
        except (OSError, ValueError) as error:
            return {"status": "FAIL", "reason": str(error)}

    def relink(name, out):
        return relink_captured_sibling(folder, result[name]["side"], Path(rows[name]["ordinary"]["path"]), out, site)

    admitted = prove_injection_graph(rows, compare, folder/"build-id-proofs", relink=relink)
    write(folder/"product-build-id-baseline.json", admitted)
    need(all(all(r[k]["status"] == "PASS" for k in ("a", "b", "c", "baseline_policy"))
             for r in admitted.values()), INJECTED + " Baseline failed; see product-build-id-baseline.json")
    return admitted
