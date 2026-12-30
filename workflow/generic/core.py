#!/usr/bin/env python3
"""Manifest-driven native Orderfile generation, replay and receipt verification."""
import argparse
import csv
import fcntl
from hashlib import sha256
from importlib.util import find_spec
from pathlib import Path
import re
import shlex
import shutil
import tarfile
from tempfile import TemporaryDirectory
from uuid import uuid4

from capture import ProfileInputs
from collected_profile import CollectedProfile
from dependencies import dependency_lock
from exclusion_policy import POLICY as EXCLUSION_POLICY, PREVAILING, apply_policy, validate_comdat_placement
from identity import build, image, project
from inline_proofs import EXCLUDED, PROMOTED, derived_root, prove
from package_inputs import package_inputs
from provenance import artifact, artifact_path, command, need, publish, read, sha, write, parse_json
from replay import cross_closure_definitions, layout, link, unpack
from temporal import generate
from alias_groups import ALIAS, bind_groups, placement_ranks

SCHEMA = "generic-orderfile-manifest-v2"
HERE = Path(__file__).resolve().parent
ORDER_FILES = ("native.order", "release.order", "identity.tsv", "coverage.json", "identity-proofs.json",
               "dependency-lock.json")
PHASE_ERRORS = (KeyError, ValueError, OSError, tarfile.TarError)


def dso_filename(name):
    need(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_+.-]+", name)
         and name not in (".", "..") and not name.startswith("-"), "DSO name must be a portable filename")
    return name


def select_profile_factory(profile, requested):
    kind = profile.get("format")
    if kind is None:
        need(requested is not None, "untyped profile requires an explicit legacy factory")
        return requested
    factories = {"profraw": ProfileInputs, "profdata": ProfileInputs,
                 "entry-v1": CollectedProfile, "temporal-capture-v1": CollectedProfile}
    need(isinstance(kind, str) and kind in factories, "unsupported profile type")
    factory = factories[kind]
    need(requested is None or requested is factory, "profile type and factory disagree")
    return factory


def manifest_policy_modes(document):
    names = ("strict_total_limit", "alias_groups", "comdat_prevailing")
    if not ({"strict_total_limit", "alias_groups"} & document.keys()):
        return None
    modes = {key: document.get(key, True) for key in names}
    need(all(type(value) is bool for value in modes.values()), "invalid exclusion mode")
    return modes


class Inputs:
    def __init__(self, manifest, profile_factory=None, *, package=None):
        self.package = package
        self.package_data = None
        if package is not None:
            target, self.package_data = package_inputs(package)
            need(target == manifest, "package target changed")
        self.manifest = manifest
        self.manifest_sha = sha(manifest)
        data = read(manifest)
        need(data["schema"] == SCHEMA, "unknown manifest schema")
        root = manifest.parent
        self.tool_versions = data.get("tool_versions")
        self.name = dso_filename(data["dso_name"])
        self.linker = artifact(root, data["tools"]["lld"])
        profdata = data["tools"].get("llvm_profdata")
        need(profdata or (data["strategy"]=="google" and data["profile"]["format"]=="entry-v1"), "missing profdata tool")
        self.profdata = artifact(root, profdata) if profdata else None
        readelf = data["tools"].get("readelf")
        located = shutil.which("readelf")
        need(readelf or located, "readelf is unavailable")
        self.readelf = artifact(root, readelf) if readelf else Path(located).absolute()
        self.exclusion_policy = data.get("exclusion_policy")
        need(self.exclusion_policy in (None, EXCLUSION_POLICY), "unknown identity exclusion policy")
        self.non_inline_limit = data.get("non_inline_limit_percent", 2)
        need(type(self.non_inline_limit) is int and 0 <= self.non_inline_limit <= 2, "invalid exclusion limit")
        self.strategy = data["strategy"]
        need(self.strategy in ("llvm-bp", "google"), "unsupported generator")
        self.policy_modes = manifest_policy_modes(data)
        standard = self.policy_modes is not None
        entry = self.strategy == "google" and data["profile"]["format"] == "entry-v1"
        if standard:
            need(not ({"alias_exclusions", "strict_exclusions"} & data.keys()), "mixed legacy and standard exclusion modes")
            self.strict_exclusions = bool(self.exclusion_policy and self.policy_modes["strict_total_limit"])
            self.alias_exclusions = bool(self.exclusion_policy and entry and self.policy_modes["alias_groups"])
            self.comdat_prevailing = bool(self.exclusion_policy and entry and self.policy_modes["comdat_prevailing"])
        else:
            self.strict_exclusions = data.get("strict_exclusions", False)
            self.alias_exclusions = data.get("alias_exclusions", False)
            self.comdat_prevailing = data.get("comdat_prevailing", False)
            need(type(self.strict_exclusions) is bool and (not self.strict_exclusions or self.exclusion_policy),
                 "strict exclusions require the bounded exclusion policy")
            need(type(self.alias_exclusions) is bool and (not self.alias_exclusions or self.exclusion_policy and entry)
                 and type(self.comdat_prevailing) is bool and (not self.comdat_prevailing or self.alias_exclusions),
                 "invalid legacy alias or COMDAT policy activation")
        self.architecture = data.get("architecture", "armv7l")
        if self.comdat_prevailing:
            need(data.get("training", {}).get("closure") and data.get("release", {}).get("closure"),
                 "COMDAT requires both captured linker closures")
        self.training, self.release = (build(root, data[k], self.architecture) for k in ("training", "release"))
        deployed = data["training"].get("deployment")
        if deployed:
            admission = artifact(root, deployed)
            record = read(admission)
            link = record["links"][self.name]
            proof = link["deployment"]
            actual = artifact(admission.parent, link["packaged_elf"])
            needs = (record["status"] == proof["status"] == "PASS"
                     and link["elf"]["sha256"] == sha(self.training["elf"])
                     and proof["link_build_id"] == self.training["build_id"]
                     and proof["packaged_build_id"] == image(actual, 3, self.architecture)[0])
            need(needs, "Training deployment receipt does not bind the linked and loaded ELFs")
            self.training["runtime_elf"] = actual
            self.training["runtime_build_id"] = proof["packaged_build_id"]
            self.training["files"].update(deployment=admission, runtime_elf=actual)
        self.closure = artifact(root, data["release"]["closure"])
        need("permitted_exclusions" not in data, "category-wide exclusions are forbidden in v2")
        self.profile_factory = select_profile_factory(data["profile"], profile_factory)
        binding = self.training["build_id"] if self.profile_factory is ProfileInputs else self.training
        self.profile = self.profile_factory(root, data["profile"], binding)
        self.files = {"manifest": self.manifest, "closure": self.closure}
        if "naming_proof" in data:
            from naming_binding import verify_binding
            self.files["naming_proof"] = verify_binding(root, data["naming_proof"], self.name, data["release"])
        if self.comdat_prevailing:
            self.training_closure = artifact(root, data["training"]["closure"])
            self.files["training_closure"] = self.training_closure
        if self.package is not None:
            self.files["package_manifest"] = self.package
            self.files.update({f"package:oracle:{i}": artifact(self.package.parent, item)
                               for i, item in enumerate(self.package_data["oracle"].get("evidence", []))})
            validation = self.package_data.get("release_validation")
            if validation:
                self.files["package:deployment"] = artifact(self.package.parent, validation["deployment"])
                if "baseline_replay_map" in validation:
                    self.files["package:baseline_replay_map"] = artifact(self.package.parent, validation["baseline_replay_map"])
        self.files.update({f"profile:{label}": path for label, path in self.profile.files.items()})
        for role, build_info in (("training", self.training), ("release", self.release)):
            self.files.update({f"{role}:{label}": path for label, path in build_info["files"].items()})
        self.proofs = self.proof_configuration(root, data.get("identity_proofs"))

    def reopen(self):
        return Inputs(self.manifest, self.profile_factory, package=self.package)

    def proof_configuration(self, root, requested):
        if requested is None:
            locations = {f"{role}_root": derived_root(image) for role, image in
                         (("training", self.training), ("release", self.release))}
            return locations if all(locations.values()) and find_spec("elftools") is not None else {}
        need(requested.keys() <= {"training_root", "release_root", "training_dwarf_root", "release_dwarf_root", "reference"}, "unknown proof configuration field")
        paths = {role: artifact_path(root/requested[role]).absolute() for role in ("training_root", "release_root")}
        need(all(p.is_dir() for p in paths.values()), "DWARF source root unavailable")
        for role in ("training", "release"):
            key = f"{role}_dwarf_root"
            if key in requested:
                recorded = Path(requested[key])
                image = getattr(self, role)
                need(recorded.is_absolute() and ".." not in recorded.parts
                     and (recorded in image["build_roots"].values() or recorded in image["source_roots"].values()),
                     "DWARF root differs from locked object build cwd")
                paths[key] = recorded
        if "reference" in requested:
            paths["reference"] = self.files["archived_inline_reference"] = artifact(root, requested["reference"])
        return paths

    def evidence(self):
        return {"manifest_sha256": self.manifest_sha, "strategy": self.strategy,
                **({"policy_modes": self.policy_modes} if self.policy_modes is not None else {}),
                "closure_sha256": sha(self.closure), **{
                    role: {"build_id": build["build_id"], "elf_sha256": sha(build["elf"]), "map_sha256": sha(build["map"])}
                    for role, build in (("training", self.training), ("release", self.release))}}


def published_generation(out):
    register = out/"active.json"
    need(register.is_file(), "Generation publication record is missing; regenerate")
    publication = read(register)
    need(publication.get("state") == "PUBLISHED", "Generation is not PUBLISHED; regenerate")
    payload = (out/"generation/generation.json").read_bytes()
    need(sha256(payload).hexdigest() == publication["generation_sha256"],
         "Generation receipt differs from its publication record; regenerate")
    receipt = parse_json(payload)
    need(receipt["status"] == "PASS" and receipt["generation_id"] == publication["generation_id"],
         "Generation ID or status differs from its publication record; regenerate")
    need(receipt["dependency_lock_sha256"] == publication["dependency_lock_sha256"],
         "Dependency lock differs from its Generation publication record; regenerate")
    return receipt, publication["generation_sha256"]


def verify_generation(out, data, lock):
    folder = out/"generation"
    receipt, generation_sha = published_generation(out)
    need(receipt["inputs"] == data.evidence(), "stale Generation or manifest; regenerate")
    locked = folder/"dependency-lock.json"
    need(read(locked) == lock and receipt["dependency_lock_sha256"] == sha(locked),
         "stale dependency lock; regenerate")
    files = ORDER_FILES + (("exclusions.json",) if data.exclusion_policy else ())
    need({file: sha(folder/file) for file in files} == receipt["outputs"], "Generation output changed")
    return receipt, generation_sha


def make_generation(out, data, token, lock):
    (out/"rejection.json").unlink(missing_ok=True)
    with TemporaryDirectory(dir=out, prefix=".generation-") as scratch:
        folder = Path(scratch)/"bundle"
        folder.mkdir()
        release_root, response = unpack(data.closure, Path(scratch)/"closure", data.release)
        profile, traces, source = data.profile.native(data.profdata, Path(scratch))
        first, repeated = folder/"native.order", Path(scratch)/"repeat.order"
        ranked, generator = generate(data.profdata, profile, traces, data.strategy, first, seed=17)
        reranked, repeated_generator = generate(data.profdata, profile, traces, data.strategy, repeated, seed=412)
        need(first.read_bytes() == repeated.read_bytes() and ranked == reranked and generator == repeated_generator,
             "independent generator processes disagree")
        marker = getattr(data.profile, "marker", None)
        if marker is not None:
            # Only the collector's explicitly bound Training phase marker may be removed here.
            ranked = [name for name in ranked if name != marker]
            reranked = [name for name in reranked if name != marker]
        aliases = bind_groups(data.training, data.release, source.get("alias_groups", {}))
        _, provisional, observed = project(ranked, data.training, data.release, alias_groups=aliases)
        proofs = prove(data, provisional)
        release, rows, coverage = project(ranked, data.training, data.release, proofs, alias_groups=aliases)
        coverage["original_outline_match_count"] = observed["selected_identities"]
        repeat_release, repeat_rows, _ = project(reranked, data.training, data.release, proofs, alias_groups=aliases)
        need(repeat_release == release, "independent Release projections disagree")
        rejected = set(coverage["categories"]) - {"INCLUDED", EXCLUDED, PROMOTED, ALIAS}
        files = ORDER_FILES
        if data.exclusion_policy:
            unregistered = None
            if data.comdat_prevailing:
                from native_link import require_no_icf
                train_root, _ = unpack(data.training_closure, Path(scratch)/"training-closure", data.training)
                require_no_icf(shlex.split((train_root/"response.txt").read_text()))
                names = {name for identity, name, _, _ in rows if identity not in aliases}
                unregistered = cross_closure_definitions(
                    train_root, data.training, release_root, data.release, names, Path(scratch)/"archive-member.o")
            release, policy = apply_policy(data, rows, proofs, aliases, unregistered=unregistered)
            need(apply_policy(data, repeat_rows, proofs, aliases, unregistered=unregistered) == (release, policy),
                 "independent exclusion decisions disagree")
            write(out/"exclusion-decision.json", policy)
            need(policy["status"] == "PASS", policy.get("reason", "exclusion policy failed"))
            write(folder/"exclusions.json", policy)
            files += ("exclusions.json",)
            rejected.clear()
            dispositions = {row["identity"]: row["classification"] for row in policy["excluded"]}
            representatives = {key: name for name, key in policy.get("ranked_alias_groups", {}).items()}
            rows = [(identity, representatives.get(identity, name), dispositions.get(identity, PREVAILING
                     if name in policy.get("ranked_comdat", {}) else
                     status if identity in representatives or name in release and status in
                     ("INCLUDED", PROMOTED) else "INCLUDED_EXACT_TU"), tu)
                    for identity, name, status, tu in rows]
            coverage = {"strict_projection_before_policy": coverage,
                        "selected_identities": len(release), "observed_identities": len(ranked),
                        "identity_match_pct": 100*len(release)/len(ranked), "exclusion_policy": data.exclusion_policy,
                        "categories": policy["categories"]}
        if not release or rejected:
            rejection = {"generation_id": token, "status": "BLOCKED",
                                         "coverage": coverage, "rejected_categories": sorted(rejected),
                                         "identities": [row for row in rows if row[2] != "INCLUDED"]}
            if aliases:
                rejection["alias_groups"] = aliases
            if proofs:
                rejection["identity_proofs"] = proofs
            write(out/"rejection.json", rejection)
            raise ValueError(f"identity gate blocked: {', '.join(sorted(rejected)) or 'empty Release order'}")
        proofs.update(aliases)
        if data.alias_exclusions:
            placement_ranks(release, proofs, policy)
        (folder/"release.order").write_text("\n".join(release)+"\n")
        with (folder/"identity.tsv").open("w", newline="") as stream:
            writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
            writer.writerow(("identity", "symbol", "result", "logical_tu"))
            writer.writerows(rows)
        write(folder/"coverage.json", coverage)
        write(folder/"identity-proofs.json", proofs)
        write(folder/"dependency-lock.json", lock)
        need(dependency_lock(data.reopen()) == lock, "dependency lock changed during Generation")
        hashes = {file: sha(folder/file) for file in files}
        write(folder/"generation.json", {"status": "PASS", "generation_id": token, "dso_name": data.name,
                                          "inputs": data.evidence(), "profile": source, "tools": lock["tools"],
                                          "generator": generator, "response_sha256": response,
                                          "dependency_lock_sha256": hashes["dependency-lock.json"],
                                          "repeat": {"native_sha256": sha(repeated), "release_sha256": hashes["release.order"],
                                                     "independent_runs": 2},
                                          "outputs": hashes, "coverage": coverage})
        generation_sha = sha(folder/"generation.json")
        publish(folder, out/"generation", "generation.json")
    write(out/"active.json", {"generation_id": token, "state": "PUBLISHED", "generation_sha256": generation_sha,
                             "dependency_lock_sha256": hashes["dependency-lock.json"]})
    return (f"Generated {out/'generation/release.order'} | {coverage['selected_identities']}/{len(ranked)} identities, "
            f"{len(release)} linker names | SHA256 {hashes['release.order']}")


def make_replay(out, data, token, lock):
    try:
        generation, generation_sha = verify_generation(out, data, lock)
        order = out/"generation/release.order"
        with TemporaryDirectory(dir=out, prefix=".replay-") as scratch:
            folder = Path(scratch)/"bundle"
            folder.mkdir()
            root, response = unpack(data.closure, Path(scratch)/"closure", data.release)
            need(response == generation["response_sha256"], "closure response changed")
            orig = link(data.linker, root, folder/"baseline", data.name)
            need(orig["elf_sha256"] == generation["inputs"]["release"]["elf_sha256"] and
                 orig["map_sha256"] == generation["inputs"]["release"]["map_sha256"],
                 "supplied Release ELF or Map differs from exact replay")
            variant = link(data.linker, root, folder/"ordered", data.name, order)
            need(variant["used_order_sha256"] == generation["outputs"]["release.order"], "LLD order bytes changed")
            ranks, aliases = layout_ranks(out, data, order)
            actual_layout = layout(folder, data.name, ranks, data.readelf, aliases=aliases,
                                   alias_placement=data.alias_exclusions)
            record_comdat_layout(actual_layout, out, data, folder, order)
            write(folder/"layout.json", actual_layout)
            current = data.reopen()
            need(verify_generation(out, current, dependency_lock(current))[1] == generation_sha,
                 "generation changed during replay")
            write(folder/"link.json", {"attempt_id": token, "generation_sha256": generation_sha,
                                      "baseline": orig, "ordered": variant, "layout_sha256": sha(folder/"layout.json"),
                                      "dependency_lock_sha256": generation["dependency_lock_sha256"]})
            publish(folder, out/"replay", "link.json")
    except (ValueError, KeyError, OSError):
        write(out/"attempt.json", {"attempt_id": token, "state": "FAILED"})
        raise
    write(out/"attempt.json", {"attempt_id": token, "state": "PUBLISHED"})
    print(f"Replayed {out/'replay/ordered'/data.name} | {actual_layout['placed_ranks']} placed")


def layout_ranks(out, data, order):
    proof = read(out/"generation/identity-proofs.json")
    policy = read(out/"generation/exclusions.json") if data.alias_exclusions else None
    return placement_ranks(order.read_text().splitlines(), proof, policy)


def record_comdat_layout(layout_report, out, data, folder, order):
    if data.comdat_prevailing:
        policy = read(out/"generation/exclusions.json")
        variant = folder/"ordered"
        layout_report["comdat_placement"] = validate_comdat_placement(
            {"elf": variant/data.name, "map": variant/"link.map"}, order.read_text().splitlines(),
            policy["ranked_comdat"])


def verify_replay(out, data, lock):
    generation, generation_sha = verify_generation(out, data, lock)
    register, folder = read(out/"attempt.json"), out/"replay"
    receipt = read(folder/"link.json")
    need(register["state"] == "PUBLISHED" and register["attempt_id"] == receipt["attempt_id"]
         and generation_sha == receipt["generation_sha256"]
         and receipt["dependency_lock_sha256"] == generation["dependency_lock_sha256"], "stale replay or failed attempt")
    need(receipt["baseline"]["elf_sha256"] == generation["inputs"]["release"]["elf_sha256"] and
         receipt["baseline"]["map_sha256"] == generation["inputs"]["release"]["map_sha256"],
         "baseline receipt diverges from the manifest")
    for variant in ("baseline", "ordered"):
        entry = receipt[variant]
        need(entry["response_sha256"] == generation["response_sha256"] and
             sha(folder/variant/data.name) == entry["elf_sha256"] and
             sha(folder/variant/"link.map") == entry["map_sha256"], "replay ELF/Map/response changed")
    need(receipt["ordered"]["used_order_sha256"] == generation["outputs"]["release.order"],
         "replay used a different order")
    ranks, aliases = layout_ranks(out, data, out/"generation/release.order")
    actual = layout(folder, data.name, ranks, data.readelf, aliases=aliases, alias_placement=data.alias_exclusions)
    record_comdat_layout(actual, out, data, folder, out/"generation/release.order")
    need(sha(folder/"layout.json") == receipt["layout_sha256"] and actual == read(folder/"layout.json"),
         "actual layout or ABI differs from the receipt")
    current = data.reopen()
    need(verify_generation(out, current, dependency_lock(current))[1] == generation_sha,
         "generation changed during verification")
    print(f"PASS | {data.name} | {generation['inputs']['strategy']} | {actual['placed_ranks']} placed | {generation_sha}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("generate", "replay", "verify"))
    manifest_arg = parser.add_mutually_exclusive_group(required=True)
    manifest_arg.add_argument("--manifest", type=Path)
    manifest_arg.add_argument("--package-manifest", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        package = args.package_manifest.resolve() if args.package_manifest else None
        need(package is None or args.phase == "generate",
             "ARM package replay/verification must use the GBS and package oracle path")
        chosen = args.manifest.resolve() if args.manifest else package_inputs(package)[0]
        out = args.out.resolve()
        out.mkdir(parents=True, exist_ok=True)
        with (out/".generic.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            token = uuid4().hex
            if args.phase == "generate":
                register = out/"active.json"
                write(register, {"generation_id": token, "state": "STARTED"})
                try:
                    data = Inputs(chosen, package=package)
                    message = make_generation(out, data, token, dependency_lock(data))
                except PHASE_ERRORS:
                    write(register, {"generation_id": token, "state": "FAILED"})
                    raise
                print(message)
            elif args.phase == "replay":
                write(out/"attempt.json", {"attempt_id": token, "state": "STARTED"})
                published_generation(out)
                data = Inputs(chosen, package=package)
                make_replay(out, data, token, dependency_lock(data))
            else:
                published_generation(out)
                data = Inputs(chosen, package=package)
                verify_replay(out, data, dependency_lock(data))
    except PHASE_ERRORS as exc:
        parser.exit(1, f"BLOCKED: {exc}\n")


if __name__ == "__main__":
    main()
