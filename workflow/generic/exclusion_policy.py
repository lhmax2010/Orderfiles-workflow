"""Optional GLib-tested, bounded exclusion policy for Common generation."""
from collections import Counter, defaultdict
import re

from alias_groups import ALIAS, TOKEN_PREFIX, indexes, token
from comdat import PREVAILING, unique_pair
from identity import functions, linked_definitions, local_duplicate_sites, parse_map, source_prefix_matches
from inline_proofs import EXCLUDED, PROMOTED
from provenance import descriptor, need

POLICY = "exclude-and-record-v1"
LOCAL_DUPLICATE = "AMBIGUOUS_LOCAL_DUPLICATE_VERIFIED"
RUNTIME_DUPLICATE = "INSTRUMENTATION_RUNTIME_DUPLICATE_VERIFIED"
PROFILE_MEMBER = re.compile(r"(?:[^()]+/)?libclang_rt\.profile[^/()]*\.a\(([^()]+)\)")


def map_ranks(record, names):
    result = defaultdict(set)
    rows = parse_map(record["map"].read_text()).values()
    for row in rows:
        if row.output != ".text" or row.size == 0:
            continue
        for name, address, _ in row.symbols:
            if name in names and row.address <= (address & ~1) < row.address + row.size:
                result[name].add((row.output, row.input, row.address, row.size))
    return result


def site_witness(record, definitions, raw):
    entries = []
    for label, index, section, offset, size, thumb, kind, section_size, comdat in sorted(raw):
        obj = record["objects"][label]
        entries.append({"object": descriptor(obj["path"]), "map_input": f"{label}:({section})",
                        "section_index": index, "section_bytes": section_size, "offset": offset,
                        "size": size, "symbol_type": kind, "thumb": bool(thumb), "comdat": comdat,
                        "logical_tu": obj["tu"][2][0], "source_sha256": obj["tu"][2][1]})
    live = [{"tu": row[2][0], "source_sha256": row[2][1], "input": row[7],
             "address": row[5], "size": row[6]} for row in sorted(definitions)]
    return {"elf": descriptor(record["elf"]), "map": descriptor(record["map"]),
            "object_definitions": entries, "live_et_rel_map_elf": live}


def sections_for_order(order, positions):
    sections = []
    need(len(order) == len(set(order)), "duplicate Orderfile spelling")
    for name in order:
        targets = positions[name]
        need(len(targets) == 1, f"ranked name has no unique Release input section: {name}")
        sections.append(next(iter(targets)))
    need(len(sections) == len(set(sections)), "multiple Orderfile names rank the same input section")
    return sections


def coverage_gate(excluded, observed, limit=2):
    identities = [row["identity"] for row in excluded if "identity" in row]
    need(len(identities) == len(set(identities)), "duplicate excluded identity")
    counts = Counter(row["classification"] for row in excluded)
    limited = len(excluded) - counts["INLINE_ONLY"]
    need(not counts["UNKNOWN"], "at least one excluded identity is UNKNOWN")
    need(observed > 0 and limited * 100 <= observed * limit, f"non-inline exclusions exceed {limit}%")
    return {"observed": observed, "excluded_count": len(excluded), "limited_exclusions": limited,
            "limit_percent": limit, "categories": dict(counts)}


def runtime_duplicate_site(training, release, name, t, r, maps):
    """Prove the extra Training definition occupies a compiler-rt archive input."""
    target = linked_definitions(release, name)
    observed = linked_definitions(training, name)
    need(len(target) == 1 and target[0][:3] == r[4:7] and len(observed) == 2,
         "runtime duplicate requires one owned Release definition and two Training definitions")
    matched = [site for site in observed if site[:3] == t[4:7]]
    extra = [site for site in observed if site[:3] != t[4:7]]
    need(len(matched) == len(extra) == 1 and extra[0][3] == 0,
         "extra Training definition is not a distinct local FUNC")
    section, start, size, _ = extra[0]
    rows = [row for row in maps if row.output == section and row.address == start and row.size == size]
    need(len(rows) == 1, "extra Training definition lacks a unique whole Map input")
    row, = rows
    label, input_section = row.input.rsplit(":(", 1)
    member = PROFILE_MEMBER.fullmatch(label)
    need(member and input_section == f".text.{name})",
         "extra Training definition is not a named compiler-rt profile archive member")
    archive, _, _ = label.rpartition("(")
    return {"archive": archive, "member": member[1], "map_input": row.input, "map_row": row.row,
            "section": section, "address": start, "size": size}


def apply_policy(data, rows, proofs, aliases, *, unregistered=None):
    from native_link import require_no_icf
    from release_validator import archive_inputs

    combine = getattr(data, "alias_exclusions", False)
    comdat = getattr(data, "comdat_prevailing", False)
    strict = getattr(data, "strict_exclusions", False)
    need(not comdat or unregistered is not None, "missing complete COMDAT linker input inventory")
    groups = {row[0] for row in rows if row[0].startswith(TOKEN_PREFIX)}
    need(combine or not (aliases or groups),
         "unsupported alias group with exclusion policy")
    need(len({row[0] for row in rows}) == len(rows), "duplicate observed identity")
    need(groups == aliases.keys(), "observed alias groups differ from identity proof")
    _, response, _ = archive_inputs(data.closure)
    require_no_icf(response)
    names = {row[1] for row in rows if row[0] not in aliases}
    t_linkage, r_linkage = defaultdict(set), defaultdict(set)
    if comdat:
        t_final, t_inputs, training, training_map = indexes(data.training, names, linkage=t_linkage)
        r_final, r_inputs, release, release_map = indexes(data.release, names, linkage=r_linkage)
    else:
        t_final, t_inputs, training, training_map = indexes(data.training, names)
        r_final, r_inputs, release, release_map = indexes(data.release, names)
    spellings = {key: sorted({member.rsplit(";", 1)[-1] for member in proof["members"]})
                 for key, proof in aliases.items()}
    positions = map_ranks(data.release, names | {name for group in spellings.values() for name in group})
    eligible, excluded, admitted_comdat = [], [], {}

    def exclude(identity, name, classification, reason, **evidence):
        if identity in aliases:
            excluded.append({"identity": identity, "name": name, "symbols": spellings[identity],
                             "classification": classification, "reason": reason,
                             "alias_proof": aliases[identity]})
            return
        excluded.append({"identity": identity, "name": name, "classification": classification, "reason": reason,
                         "training": site_witness(data.training, training[name], t_inputs[name]),
                         "release": site_witness(data.release, release[name], r_inputs[name]),
                         "release_map_sections": sorted(positions[name]),
                         "inline_proof": proofs.get(identity), **evidence})
        if comdat and name in unregistered:
            excluded[-1]["other_linker_definitions"] = unregistered[name]

    for identity, name, status, _ in rows:
        if identity in aliases:
            proof = aliases[identity]
            symbols = spellings[identity]
            need(identity == token(proof["members"]) and len(symbols) == len(proof["members"]) >= 2,
                 "alias identity or members differ")
            if status == ALIAS and proof.get("verdict") == ALIAS:
                site = proof["release"]
                section = (site["output"], site["input"], site["address"], site["size"])
                if proof["symbols"] == symbols and all(positions[symbol] == {section} for symbol in symbols):
                    eligible.append((identity, symbols[0]))
                    continue
                status = "alias members do not share one exact Release input"
            exclude(identity, symbols[0], "UNKNOWN", proof.get("error", status))
            continue
        prefix, _, _ = identity.rpartition(";")
        t = [d for d in training[name] if not prefix or
             source_prefix_matches(data.training, d[0], d[1], prefix)]
        r = [d for d in release[name] if len(t) == 1 and d[2] == t[0][2]]
        sections = {(d[0], d[1]) for d in r_inputs[name]}
        unique_release = len(positions[name]) == len(sections) == len(r_final[name]) == 1
        if status == EXCLUDED and proofs.get(identity, {}).get("verdict") == EXCLUDED:
            exclude(identity, name, "INLINE_ONLY", status)
        elif strict and not (combine or comdat) and status == "AMBIGUOUS_EXACT_SYMBOL":
            try:
                need(len(t) == len(r) == 1, "ambiguous Training identity lacks an exact Release TU")
                if len(r_final[name]) == 1:
                    classification = RUNTIME_DUPLICATE
                    evidence = {"runtime_duplicate_site": runtime_duplicate_site(
                        data.training, data.release, name, t[0], r[0], training_map)}
                else:
                    classification = LOCAL_DUPLICATE
                    evidence = {"local_duplicate_sites": local_duplicate_sites(
                        data.release, name, release[name], positions[name], release_map)}
            except ValueError as error:
                exclude(identity, name, "UNKNOWN", str(error))
            else:
                exclude(identity, name, classification, status, **evidence)
        elif strict and not (combine or comdat):
            if status in ("INCLUDED", PROMOTED):
                need(unique_release and len(release[name]) == 1
                     and next(iter(release[name]))[7] == next(iter(positions[name]))[1],
                     "rank lacks exact Release ET_REL and Map ownership")
                eligible.append((identity, name))
            else:
                exclude(identity, name, "UNKNOWN", status)
        elif len(positions[name]) > 1 or len(sections) > 1:
            reason = "competing Release input sections"
            if comdat:
                try:
                    need(not name.startswith("#") and not any(char.isspace() for char in name)
                         and len(t) == 1
                         and status in ("INCLUDED", "AMBIGUOUS_EXACT_SYMBOL", "RELEASE_TU_MISMATCH"),
                         "COMDAT candidate is outside uniquely bound linker or profile scope")
                    need(name not in unregistered, "same-name linker definition outside the proved COMDAT")
                    proof = unique_pair((t_linkage[name], t_final[name], training[name], t_inputs[name]),
                                        (r_linkage[name], r_final[name], release[name], r_inputs[name]))
                    owner = proof["release"]
                    need(len(positions[name]) == 1 and next(iter(positions[name]))[0:2]
                         == (owner["output"], owner["input"]), "COMDAT rank has no unique live Release input")
                except ValueError as error:
                    reason = str(error)
                else:
                    admitted_comdat[identity] = {"name": name, **proof}
                    eligible.append((identity, name))
                    continue
            exclude(identity, name, "AMBIGUOUS_NAME", reason)
        elif status == "IRPGO_NAMESPACE_MISMATCH" and prefix and training[name] and not t:
            exclude(identity, name, "IRPGO_NAMESPACE", status)
        elif identity not in aliases and unique_release and (
            status in ("INCLUDED", PROMOTED)
            or status == "AMBIGUOUS_EXACT_SYMBOL" and prefix and len(t) == len(r) == 1
        ):
            need(len(release[name]) == 1 and next(iter(release[name]))[7] == next(iter(positions[name]))[1],
                 "ranked section lacks exact Release ET_REL and Map ownership")
            eligible.append((identity, name))
        elif status in ("NO_RELEASE_OUTLINE", "AMBIGUOUS_EXACT_SYMBOL") and len(t) == 1 and not r:
            exclude(identity, name, "NO_RELEASE_OUTLINE", "exact Training TU has no Release definition")
        else:
            exclude(identity, name, "UNKNOWN", status)

    rejected_names = excluded_spellings(excluded)
    order, ranked_aliases = [], {}
    for identity, name in eligible:
        if rejected_names.intersection(spellings.get(identity, (name,))):
            exclude(identity, name, "UNKNOWN", "same spelling belongs to a separately excluded Training identity")
        else:
            order.append(name)
            if identity in aliases:
                ranked_aliases[name] = identity
    result = {"policy": POLICY, "excluded": excluded, "observed": len(rows), "emitted": len(order),
              "eligible_sections": {name: sorted(positions[name]) for name in order},
              "categories": dict(Counter(row["classification"] for row in excluded))}
    if combine:
        result.update(alias_groups=len(aliases), ranked_alias_groups=ranked_aliases,
                      total_limit_percent=2 if strict or getattr(data, "policy_modes", None) is None else None)
    if comdat:
        banned = excluded_spellings(excluded)
        result["ranked_comdat"] = {row["name"]: row for identity, row in admitted_comdat.items()
                                  if row["name"] in order and row["name"] not in banned}
    try:
        need(order, "empty Release order")
        sections_for_order(order, positions)
        result.update(coverage_gate(excluded, len(rows), data.non_inline_limit))
        if strict or (combine and getattr(data, "policy_modes", None) is None):
            limit = 2 if combine else data.non_inline_limit
            need(len(excluded) * 100 <= len(rows) * limit, f"total exclusions exceed {limit}%")
    except ValueError as error:
        result["status"] = "BLOCKED"
        result["reason"] = str(error)
    else:
        result["status"] = "PASS"
    return order, result


def excluded_spellings(excluded):
    return {name for row in excluded for name in row.get("symbols", (row["name"],))}


def validate_comdat_placement(candidate, order, proofs):
    need(len(order) == len(set(order)) and proofs.keys() <= set(order), "COMDAT rank accounting differs")
    symbols = functions(candidate["elf"], set(proofs))
    positions = map_ranks(candidate, set(proofs))
    result = {}
    for name in order:
        if name not in proofs:
            continue
        bound = proofs[name]["release"]
        need(len(positions[name]) == len(symbols[name]) == 1, "placed COMDAT has competing ELF or Map owners")
        output, label, start, span = next(iter(positions[name]))
        section, address, size = next(iter(symbols[name]))
        need(name == proofs[name]["name"] and (output, label) == (bound["output"], bound["input"])
             and section == output and size == bound["size"] and start <= address < address + size <= start + span,
             "placed COMDAT differs from its proven live input")
        result[name] = {"signature": bound["signature"], "input": label, "address": address, "size": size}
    addresses = [entry["address"] for entry in result.values()]
    need(addresses == sorted(set(addresses)), "placed COMDAT addresses violate rank order")
    return result


def validate_placement(base, candidate, order, excluded, *, comdat=None):
    """Prove the ordered block and the relative order of all other .text inputs."""
    banned = excluded_spellings(excluded)
    need(not banned.intersection(order), "excluded name was assigned a rank")
    positions = map_ranks(candidate, set(order) | banned)
    planned = [section[1] for section in sections_for_order(order, positions)]
    excluded_inputs = {section[1] for name in banned for section in positions[name]}
    for row in excluded:
        if row["classification"] == RUNTIME_DUPLICATE:
            owner, = row["release"]["live_et_rel_map_elf"]
            excluded_inputs.add(owner["input"])
        elif row["classification"] == LOCAL_DUPLICATE:
            excluded_inputs.update(site["map_input"] for site in row["local_duplicate_sites"])
    need(not set(planned).intersection(excluded_inputs),
         "an excluded name shares a ranked input section")

    def ordered_labels(img):
        return [r.input for r in parse_map(img["map"].read_text()).values()
                if r.output == ".text" and r.size and r.input != "<internal>:(.text.thunk)"]

    before, after = ordered_labels(base), ordered_labels(candidate)
    ranked = set(planned)
    need(all(after.count(label) == 1 for label in planned), "ranked input label not unique in candidate Map")
    start = after.index(planned[0])
    need(after[start:start+len(planned)] == planned, "ordered region includes unranked input or violates rank order")
    need([label for label in before if label not in ranked] == [label for label in after if label not in ranked],
         "unranked input sections changed default relative order")
    proof = {"ranked_input_sections": len(planned), "placed": len(planned), "placement_percent": 100,
             "unranked_relative_order_preserved": True, "excluded_names_unranked": sorted(banned)}
    if comdat is not None:
        proof["comdat_placement"] = validate_comdat_placement(candidate, order, comdat)
    return proof
