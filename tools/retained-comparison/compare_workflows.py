"""Compare scoped Google-compatible and LLVM-native measurement receipts."""
import argparse
import csv
import json
import math
import sys
from pathlib import Path
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/"workflow/generic"))
from provenance import read

ARMS = ("google", "llvm-native")
METRICS = {
    "training": ("build_wall_s", "collection_wall_s", "instrumented_elf_bytes"),
    "host_processing": ("raw_bytes", "profile_wall_s", "generator_wall_s", "projection_wall_s",
                        "validation_publication_wall_s", "total_wall_s", "total_cpu_s", "peak_tree_rss_bytes",
                        "profile_cpu_s", "generator_cpu_s", "projection_cpu_s", "validation_publication_cpu_s",
                        "profile_peak_tree_rss_bytes", "generator_peak_tree_rss_bytes",
                        "projection_peak_tree_rss_bytes", "validation_publication_peak_tree_rss_bytes",
                        "indexed_profile_bytes", "repeat_order_bytes", "unpacked_closure_bytes",
                        "published_bytes", "accounted_bytes"),
    "collector": ("observed_identities", "set_jaccard", "rank_tau", "max_rank_shift", "fixed_input_repeat_passes"),
    "generator": ("order_variants", "fixed_input_repeat_passes", "max_startup_rank_shift"),
    "held_out": ("observed_identities", "ranked_bytes", "file_pages_4k"),
    "device": ("wall_ms", "first_frame_ms", "fps", "exec_code_rss_kib", "exec_code_pss_kib",
               "minor_faults", "major_faults", "cycles", "instructions"),
    "correctness": ("abi_pass", "unwind_pass", "functional_oracle_pass", "thunk_bytes", "adapter_loc"),
}
SCOPE = ("package", "experiment", "machine", "release_closure", "workload", "category")


def scope_key(row):
    scope = tuple(row[key] for key in SCOPE)
    if any(not isinstance(val, str) or not val or val == "UNKNOWN" for val in scope):
        raise ValueError("comparison scope is missing or unresolved")
    if scope[-1] not in METRICS:
        raise ValueError("unknown comparison category")
    return scope


def compare(documents):
    groups = {}
    for source in documents:
        if source.get("schema") != "workflow-comparison-v1":
            raise ValueError("wrong comparison receipt schema")
        for row in source.get("scopes", []):
            scope = scope_key(row)
            groups.setdefault(scope, {})
        for row in source["records"]:
            scope = scope_key(row)
            metric, arm, pair = row["metric"], row["arm"], row["pair"]
            if metric not in METRICS[scope[-1]] or arm not in ARMS or not isinstance(pair, str) or not pair:
                raise ValueError("unexpected workflow measurement")
            value = row["value"]
            if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value):
                raise ValueError("use absent measurements instead of invented numeric values")
            if not isinstance(row["evidence"], str) or not row["evidence"]:
                raise ValueError("missing receipt evidence")
            group = groups.setdefault(scope, {})
            component = group.setdefault(metric, {})
            key = (arm, pair)
            if key in component:
                raise ValueError("duplicate measurement in one scope")
            component[key] = row
    results = []
    for scope, measured in sorted(groups.items()):
        for metric in METRICS[scope[-1]]:
            observations = measured.get(metric, {})
            groups_by_arm = [{pair: row for (side, pair), row in observations.items() if side == arm} for arm in ARMS]
            left, right = groups_by_arm
            paired = sorted(left.keys() & right.keys())
            enough = bool(left) and bool(right)
            summary = {**dict(zip(SCOPE, scope)), "metric": metric,
                       **{f"{arm}_n": len(data) for arm, data in zip(ARMS, groups_by_arm)},
                       **{arm: median(row["value"] for row in data.values()) if data else "NOT_MEASURED"
                          for arm, data in zip(ARMS, groups_by_arm)},
                       "pair_n": len(paired),
                       "paired_native_minus_google": (median(right[p]["value"] - left[p]["value"] for p in paired)
                                                       if paired else "NOT_MEASURED"),
                       "status": ("MATCHED_SCOPE" if enough else "NOT_MEASURED"),
                       "observations": [observations[key] for key in sorted(observations)]}
            results.append(summary)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipts", nargs="+", type=Path)
    parser.add_argument("--json", type=Path, required=True)
    parser.add_argument("--tsv", type=Path, required=True)
    args = parser.parse_args()
    results = compare(read(path) for path in args.receipts)
    args.json.write_text(json.dumps(results, indent=2) + "\n")
    fields = [*SCOPE, "metric", "google_n", "llvm-native_n", "google", "llvm-native", "pair_n",
              "paired_native_minus_google", "status"]
    with args.tsv.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fields, delimiter="\t", lineterminator="\n", extrasaction="ignore")
        writer.writeheader()
        writer.writerows(results)


if __name__ == "__main__":
    main()
