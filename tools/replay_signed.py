"""Regenerate signed orders from retained manifests without a build or device."""
import argparse
from concurrent.futures import ProcessPoolExecutor
import csv
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "workflow" / name) for name in ("generic", "v1")]
from cli import vendor
from core import Inputs, make_generation, verify_generation
from dependencies import dependency_lock
from provenance import artifact_path, need, read, relocated_artifacts, sha


def retained_target(origin):
    if origin.parent.name == "named-orders":
        lane = origin.parents[1]
        generation = lane / "generate" / origin.name.removesuffix(".order")
        targets = [generation / "target.json"]
    else:
        generation = origin.parents[1]
        targets = [generation / "target.json", generation / "TARGET.json", generation.parent / "TARGET.json"]
    receipt = read(generation / "generation/generation.json")
    lock_path = generation / "generation/dependency-lock.json"
    need(sha(lock_path) == receipt["dependency_lock_sha256"], "retained dependency lock changed")
    targets.append(artifact_path(Path(read(lock_path)["inputs"]["manifest"]["path"])))
    matches = {p.resolve() for p in targets if p.is_file() and sha(p) == receipt["inputs"]["manifest_sha256"]}
    need(len(matches) == 1, "retained manifest absent or differs from generation")
    return matches.pop(), receipt


def replay(args):
    *job, mirror = args
    with relocated_artifacts(mirror, job[-1]):
        return replay_one(job)


def replay_one(args):
    name, origin, signed, required, output = args
    try:
        origin = artifact_path(origin)
        manifest, old = retained_target(origin)
        need(sha(signed) == required == sha(origin) == old["outputs"]["release.order"],
             "recorded and signed order digests disagree")
        data = Inputs(manifest)
        need(old["inputs"] == data.evidence(), "retained Generation artifacts differ")
        lock = dependency_lock(data)
        output.mkdir(parents=True)
        make_generation(output, data, "offline-replay", lock)
        verify_generation(output, data, lock)
        generated = output / "generation/release.order"
        if generated.read_bytes() != signed.read_bytes():
            before, after = signed.read_text().splitlines(), generated.read_text().splitlines()
            first = next((i for i, (a, b) in enumerate(zip(before, after), 1) if a != b), min(len(before), len(after)) + 1)
            return name, "DIFF", required, sha(generated), f"first different line {first}; {len(before)} vs {len(after)} lines"
        return name, "MATCH", required, sha(generated), "byte-identical"
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        # Detailed diagnostics stay with the caller's private scratch.
        (output.parent).mkdir(parents=True, exist_ok=True)
        (output.parent / (output.name + ".error")).write_text(str(error) + "\n")
        return name, "BLOCKED", required, "", type(error).__name__


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("signed", type=Path, help="signed order catalogue with SOURCES.tsv and SHA256SUMS")
    parser.add_argument("output", type=Path, help="new scratch directory")
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--artifact-root", type=Path,
                        help="read-only mirror whose relative paths are the original absolute paths without the leading slash")
    options = parser.parse_args()
    signed, output = options.signed.resolve(), options.output.resolve()
    mirror = options.artifact_root.resolve(strict=True) if options.artifact_root else None
    need(mirror is None or (mirror.is_dir() and not output.is_relative_to(mirror)),
         "the output cannot be inside the read-only artifact root")
    lines = [line.split(maxsplit=1) for line in (signed / "SHA256SUMS").read_text().splitlines()]
    pins = {name.removeprefix("./"): digest for digest, name in lines}
    with (signed / "SOURCES.tsv").open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    need(len(lines) == len(rows) == len(pins) and set(pins) == {row["copy"] for row in rows},
         "signed catalogue inventories disagree")
    need(all(not Path(name).is_absolute() and ".." not in Path(name).parts for name in pins),
         "signed catalogue path escapes its root")
    output.mkdir()
    vendor(output)
    tasks = [(r["copy"], Path(r["original"]), signed / r["copy"], pins[r["copy"]],
              output / r["copy"].removesuffix(".order"), mirror) for r in rows]
    with (output / "comparison.tsv").open("w", newline="") as stream, ProcessPoolExecutor(options.workers) as pool:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(("order", "status", "signed_sha256", "regenerated_sha256", "detail"))
        matched = 0
        for row in pool.map(replay, tasks):
            writer.writerow(row)
            stream.flush()
            matched += row[1] == "MATCH"
    print(f"{matched}/{len(tasks)} byte-identical orders")
    return matched != len(tasks)


if __name__ == "__main__":
    raise SystemExit(main())
