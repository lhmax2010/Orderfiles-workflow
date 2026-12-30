"""Validate installed, isolated GBS layout-replay RPMs against a Common publication."""
import argparse
from collections import Counter
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
from posixpath import normpath
import re
import shlex
import stat
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

from arm_gate import compare, states_for_file
from core import Inputs, layout_ranks, verify_generation
from dependencies import dependency_lock
from identity import image, parse_map
from package_inputs import package_inputs
from provenance import artifact, descriptor, digest, need, publish, read, sha, write
from replay import layout, places


MAP_INPUT = re.compile(r"^([ \t]*[0-9a-f]+\s+[0-9a-f]+\s+[0-9a-f]+\s+\d+ {9})(\S[^:]*)(:\(.*\))$", re.M)
UNAPPROVED = ("--icf", "--call-graph-profile-sort", "--irpgo-profile", "--bp-",
              "--symbol-ordering-file", "--no-symbol-ordering-file")
RPM_NAMES = {
    "baseline": "orderfile-layout-baseline-*.rpm",
    "ordered": "orderfile-layout-candidate-*.rpm",
    "evidence": "orderfile-layout-[0-9]*.rpm",
}


def checked_archive_root(name):
    need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name) is not None, "invalid or escaping archive_root")
    return name


def archive_inputs(path):
    with tarfile.open(path) as stream:
        root = None
        entries = {}
        response = None
        for element in stream:
            if not element.isfile():
                need(element.isdir(), "LLD archive must contain only files and directories")
                continue
            posix = PurePosixPath(element.name)
            need(not posix.is_absolute() and ".." not in posix.parts and len(posix.parts) >= 2,
                 "invalid LLD archive member")
            name = checked_archive_root(posix.parts[0])
            if root is None:
                root = name
            need(name == root, "multiple LLD archive roots")
            key = "/".join(posix.parts[1:])
            with stream.extractfile(element) as data:
                if key == "response.txt":
                    need(response is None, "multiple LLD response entries")
                    response = shlex.split(data.read().decode())
                else:
                    need(key not in entries, "duplicate LLD file")
                    entries[key] = sha256(data.read()).hexdigest()
    need(response and entries and response[:2] == ["--chroot", "."], "invalid captured LLD response")
    return root, response, entries


def response_policy(args, mode):
    need(mode in ("explicit-off", "captured-defaults"), "invalid link policy")
    prefixes = (*UNAPPROVED, *(prefix[1:] for prefix in UNAPPROVED))
    configured = [arg for arg in args if arg.startswith(prefixes)]
    expected = {"--icf=none", "--call-graph-profile-sort=none"} if mode == "explicit-off" else set()
    need(set(configured) == expected and len(configured) == len(expected), "unapproved Release layout option")


def normalized(args, prefix=""):
    words = iter(args)
    result = []
    ordering = []
    for arg in words:
        if arg in ("-Map", "--Map", "-o"):
            need(next(words, None) is not None, "LLD response lacks option value")
        elif arg.startswith(("-Map=", "--Map=", "--reproduce=")) or arg == "--no-demangle":
            continue
        elif arg.startswith("--symbol-ordering-file="):
            ordering.append(arg.split("=", 1)[1])
        elif arg == "--symbol-ordering-file":
            ordering.append(next(words, ""))
        else:
            result.append(arg.removeprefix(prefix))
    return result, ordering


def compare_closures(frozen, replayer, order, policy):
    initial_root, a, input_files = archive_inputs(frozen)
    _, b, variant_files = archive_inputs(replayer)
    need(b[:4] == ["--chroot", ".", "--chroot", "."], "invalid nested reproduction response")
    options, original_orders = normalized(a)
    need(not original_orders, "frozen Release already contains an Orderfile")
    response_policy(options, policy)
    _, order_arguments = normalized(b[2:])
    need(len(order_arguments) == 1, "actual replay must consume one published Orderfile")
    selection = PurePosixPath(order_arguments[0])
    need(not selection.is_absolute() and ".." not in selection.parts
         and len(selection.parts) > 2 and selection.parts[-2:] == (initial_root, "startup.order"),
         "invalid or escaping archive_root in actual order argument")
    evidence = variant_files.pop(selection.as_posix(), None)
    need(evidence == sha(order), "RPM did not use the published Orderfile")
    prefix = selection.parent.as_posix() + "/"
    normalized_variant = {}
    for key, value in variant_files.items():
        need(key == "version.txt" or key.startswith(prefix), "replay input is outside its archive_root")
        new_key = key.removeprefix(prefix)
        need(new_key not in normalized_variant, "duplicate normalized replay input")
        normalized_variant[new_key] = value
    post_options, _ = normalized(b[2:], prefix)
    need(options == post_options and input_files == normalized_variant, "Release closure or actual LLD options differ")
    return input_files


def canonical_input_object(label, guest_cwd, members):
    if label == "<internal>":
        return label
    archive, delimiter, member = label.partition("(")
    path = normpath(archive).lstrip("/")
    if path not in members and not archive.startswith("/"):
        path = normpath(f"{guest_cwd}/{path}").lstrip("/")
    need(path in members, f"Map input outside frozen closure: {label}")
    return path + delimiter + member


def canonical_map(mapping, guest_cwd, members):
    def replace(match):
        lead, label, tail = match.groups()
        return lead + canonical_input_object(label, guest_cwd, members) + tail

    return MAP_INPUT.sub(replace, mapping.read_text())


def extract_rpm(rpm, output, wanted):
    """Read the accepted newc RPM payload; materialize only requested regular members."""
    output.mkdir()
    seen = set()
    with subprocess.Popen(["rpm2cpio", rpm], stdout=subprocess.PIPE) as process:
        stream = process.stdout
        while True:
            header = stream.read(110)
            need(len(header) == 110 and header[:6] == b"070701", "invalid RPM cpio payload")
            mode, size, name_size = (int(header[i:i+8], 16) for i in (14, 54, 94))
            need(0 < name_size < 65536, "invalid RPM member name")
            record = stream.read(name_size)
            need(len(record) == name_size and record.endswith(b"\0"), "truncated RPM member name")
            raw = record[:-1].decode()
            stream.read(-(110 + name_size) % 4)
            if raw == "TRAILER!!!":
                break
            path = PurePosixPath(raw)
            need(not path.is_absolute() and ".." not in path.parts, "RPM payload path escapes extraction")
            name = str(path)
            if name in wanted:
                need(stat.S_ISREG(mode) and name not in seen, "required RPM member must be unique and regular")
                payload = stream.read(size)
                need(len(payload) == size, "truncated RPM member")
                (output / wanted[name]).write_bytes(payload)
                seen.add(name)
            else:
                remaining = size
                while remaining:
                    part = stream.read(min(remaining, 65536))
                    need(part, "truncated RPM member")
                    remaining -= len(part)
            stream.read(-size % 4)
        stream.read()
        need(process.wait() == 0, "rpm2cpio failed")
    need(seen == wanted.keys(), f"RPM does not contain required members: {wanted.keys()-seen}")


def segments(path):
    from elftools.elf.elffile import ELFFile
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        result = []
        for seg in elf.iter_segments():
            typ, flags, align = seg["p_type"], seg["p_flags"], seg["p_align"]
            if typ == "PT_LOAD":
                need(seg["p_filesz"] <= seg["p_memsz"] and seg["p_offset"] + seg["p_filesz"] <= path.stat().st_size
                     and (align in (0, 1) or (align & (align-1) == 0
                         and (seg["p_offset"]-seg["p_vaddr"]) % align == 0)), "invalid PT_LOAD file extent or alignment")
            result.append((typ, flags, align))
        need(any(typ == "PT_LOAD" and flags & 1 for typ, flags, _ in result), "ELF has no executable PT_LOAD")
        return sorted(result)


def compare_segments(baseline, candidate):
    expected = segments(baseline)
    need(expected == segments(candidate), "ELF segment inventory changed")
    return expected


def same_arm_states(before, after, names):
    state = states_for_file(before, names)
    need(set(state) == names and state == states_for_file(after, names), "ELF ARM/Thumb identity changed")
    return state


def live_sections(path):
    return Counter((r.input, r.output, r.size) for r in parse_map(path.read_text()).values()
                   if r.size and r.output in (".text", ".init", ".fini") and not r.input.startswith("<internal>:"))


def loader_provider(stderr, name, target):
    matches = [Path(line.split("calling init:",1)[1].strip()).resolve() for line in stderr.splitlines()
               if "calling init:" in line and Path(line.split("calling init:",1)[1].strip()).name == name]
    need(matches == [target.resolve()], "oracle loader did not use the manifest-bound DSO")


def run_oracle(contract, target, directory, assets, repo):
    directory.mkdir()
    args = []
    for arg in contract["argv"]:
        substitutions = {"{artifact}": str(target), "{evidence}": str(directory),
                         "{assets}/": str(assets) + "/", "{repo}/": str(repo) + "/",
                         "{python}": sys.executable}
        for placeholder, replacement in substitutions.items():
            if arg == placeholder or (placeholder.endswith("/") and arg.startswith(placeholder)):
                arg = arg.replace(placeholder, replacement, 1)
                break
        args.append(arg)
    blocked = {"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_DEBUG", "LLVM_PROFILE_FILE", "ORDERFILE_ENTRY_PATH"}
    env = {key: value for key, value in os.environ.items() if key not in blocked}
    observed = subprocess.run(args, capture_output=True, timeout=240, env=env, check=False)
    (directory/"stdout").write_bytes(observed.stdout)
    (directory/"stderr").write_bytes(observed.stderr)
    write(directory/"argv.json", args)
    need(observed.returncode == 0 and sha(directory/"stdout") == contract["expected_stdout_sha256"],
         "dynamic oracle stdout or execution changed")
    return contract["expected_stdout_sha256"]


def validate(package, generation, lane, output, asset_root, *, frozen_linker_receipt=None,
             prove_shared_warnings=False):

    manifest, contract = package_inputs(package)
    data = Inputs(manifest, package=package)
    policy = contract.get("release_validation")
    need(policy, "package lacks release_validation contract")
    deployment = artifact(package.parent, policy["deployment"])
    lock = dependency_lock(data)
    receipt, registered_sha = verify_generation(generation, data, lock)
    order = generation/"generation/release.order"
    ranks = order.read_text().splitlines()
    inspection_ranks, aliases = layout_ranks(generation, data, order)
    names = {row.split("\t")[1] for row in (generation/"generation/identity.tsv").read_text().splitlines()[1:]
             if row.split("\t")[2] in {"INCLUDED", "MATCHED_UNRANKED", "TRAINING_INLINE_TO_RELEASE_OUTLINE_VERIFIED",
                                      "COMDAT_PREVAILING_UNIQUE"}}
    names.update(name for group in aliases for name in group)
    need(set(ranks) <= names, "published ranks lack identity proof")
    rpms = {}
    for role, pattern in RPM_NAMES.items():
        matches = list(lane.glob(pattern))
        need(len(matches) == 1, f"missing or ambiguous {role} RPM")
        rpms[role], = matches
    rpm_hashes = {role: descriptor(rpm) for role, rpm in rpms.items()}
    output.parent.mkdir(parents=True, exist_ok=True)
    need(not output.exists(), "validation output already exists")
    with TemporaryDirectory(dir=output.parent, prefix=".common-validation-") as temporary:
        stage = Path(temporary)/"validated"
        stage.mkdir()
        ev = stage/"link-evidence"
        evidence = {name: name for name in ("baseline.map", "candidate.map", "candidate.log", "candidate-link.tar",
                                             "startup.order", "link-timing.txt", "lld.sha256")}
        if frozen_linker_receipt:
            evidence.pop("lld.sha256")
        extract_rpm(rpms["evidence"], ev, {f"usr/share/orderfile-layout/{name}": value for name, value in evidence.items()})
        observed_linker = (frozen_linker_receipt or ev/"lld.sha256").read_text().split()[0]
        need(observed_linker == policy["lld_sha256"], "wrong actual LLD SHA256")
        need(sha(ev/"startup.order") == sha(order), "RPM order file differs from publication")
        members = compare_closures(data.closure, ev/"candidate-link.tar", order, policy["link_policy"])
        parent = PurePosixPath(contract["install_path"]).parent.relative_to("/")
        for role, suffix in (("baseline", "baseline"), ("ordered", "candidate")):
            extract_rpm(rpms[role], stage/role, {str(parent / f"orderfile-{suffix}" / data.name): data.name})
            (stage/role/"link.map").symlink_to(Path("..")/"link-evidence"/f"{suffix}.map")
        base, cand = stage/"baseline"/data.name, stage/"ordered"/data.name
        base_map, cand_map = base.with_name("link.map"), cand.with_name("link.map")
        need(sha(base) == sha(data.release["elf"]) == sha(deployment), "frozen deployment or baseline ELF differs")
        map_receipt = {"frozen": sha(data.release["map"]), "replayed": sha(base_map), "candidate": sha(cand_map)}
        alias_input = None
        if policy["map_paths"] == "archive-paths":
            directories = set(data.release["build_roots"].values())
            need(len(directories) == 1, "canonical Map needs a single recorded guest build directory")
            cwd, = directories
            def alias_input(value):
                obj, section = value.rsplit(":(", 1)
                return canonical_input_object(obj, cwd, members) + ":(" + section
            frozen_map = canonical_map(data.release["map"], cwd, members)
            same_map = canonical_map(base_map, cwd, members)
            candidate_map = canonical_map(cand_map, cwd, members)
            need(frozen_map == same_map, "baseline Map differs after canonical input path projection")
            for name, value in (("frozen", frozen_map), ("baseline", same_map), ("candidate", candidate_map)):
                file = ev/f"{name}.normalized.map"
                file.write_text(value)
                map_receipt[f"normalized_{name}"] = sha(file)
        else:
            need(map_receipt["frozen"] == map_receipt["replayed"], "baseline Map bytes changed")
        if "baseline_replay_map" in policy:
            expected = artifact(package.parent, policy["baseline_replay_map"])
            need(sha(expected) == map_receipt["replayed"], "replay Map differs from its locked byte reference")
        need(live_sections(base_map) == live_sections(cand_map), "live input section identities or sizes changed")
        actual_layout = layout(stage, data.name, inspection_ranks, data.readelf, aliases=aliases,
                               canonical_alias_input=alias_input, alias_placement=data.alias_exclusions)
        shared_proofs = []
        if prove_shared_warnings:
            from shared_order_warning import prove
            archive_root, _, _ = archive_inputs(data.closure)
            proof_map = ev/"candidate.normalized.map" if alias_input else cand_map
            def canonical(label):
                return canonical_input_object(label, cwd, members)
            shared_proofs = prove(ev/"candidate.log", data.closure, archive_root, members, data.release,
                                  cand, proof_map, ranks, places(stage/"baseline", data.name, ranks),
                                  places(stage/"ordered", data.name, ranks),
                                  canonical=canonical if alias_input else None)
            need(shared_proofs, "requested shared-warning proof has no actual LLD warning")
        else:
            need(not re.search(r"warning:.*(?:order|undefined)", (ev/"candidate.log").read_text(), re.I),
                 "LLD candidate warnings were not admitted")
        placement = None
        if data.exclusion_policy:
            from exclusion_policy import validate_placement
            exclusions = read(generation/"generation/exclusions.json")
            placement = validate_placement({"map": base_map}, {"elf": cand, "map": cand_map}, ranks,
                                           exclusions["excluded"], comdat=exclusions.get("ranked_comdat"))
        states = same_arm_states(base, cand, names)
        segment_inventory = compare_segments(base, cand)
        places(stage/"baseline", data.name, sorted(names))
        places(stage/"ordered", data.name, sorted(names))
        arm = compare((base, base_map), (cand, cand_map), ranks, data.readelf)
        runtime = {role: run_oracle(contract["oracle"], payload, stage/f"oracle-{role}", asset_root,
                                     Path(__file__).resolve().parents[2])
                   for role, payload in (("baseline", base), ("ordered", cand))}
        reopened = data.reopen()
        need(verify_generation(generation, reopened, dependency_lock(reopened))[1] == registered_sha,
             "publication changed during release validation")
        need(sha(deployment) == policy["deployment"]["sha256"] and
             {role: descriptor(rpm) for role, rpm in rpms.items()} == rpm_hashes,
             "deployment or RPM changed during validation")
        write(stage/"VALIDATION.json", {"status": "PASS", "package": contract["package"], "soname": data.name,
              "generation_sha256": registered_sha, "order_sha256": sha(order), "coverage": receipt["coverage"],
              "closure_sha256": sha(data.closure), "input_members": len(members), "linker_sha256": observed_linker,
              "linker_evidence": "frozen GBS evidence" if frozen_linker_receipt else "GBS RPM embedded SHA",
              "rpms": rpm_hashes,
              "elf": {role: {"build_id": image(file, 3)[0], "sha256": sha(file)} for role, file in
                      (("baseline", base), ("ordered", cand))},
              **({"shared_order_warning_proofs": shared_proofs} if prove_shared_warnings else {}),
              "map": map_receipt, "layout": actual_layout, "segments": segment_inventory,
              **({"exclusion_placement": placement} if placement else {}),
              "states": states, "arm": arm, "oracle_stdout_sha256": runtime})
        publish(stage, output, "VALIDATION.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("package", "generation", "rpm-dir", "out", "assets"):
        parser.add_argument("--"+key, required=True, type=Path)
    parser.add_argument("--frozen-linker-receipt", type=Path,
                        help="Historical GBS linker receipt, SHA-bound by the independently verified inventory")
    args = parser.parse_args()
    try:
        validate(args.package.resolve(), args.generation.resolve(), args.rpm_dir.resolve(), args.out.resolve(),
                 args.assets.resolve(), frozen_linker_receipt=args.frozen_linker_receipt)
    except (ValueError, OSError, KeyError, tarfile.TarError, subprocess.SubprocessError) as error:
        parser.exit(1, f"BLOCKED: {error}\n")


if __name__ == "__main__":
    main()
