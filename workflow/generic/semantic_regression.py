"""Compare admitted v2 publications, including the input identities in provenance."""
import argparse
from pathlib import Path

from provenance import need, read, sha

SEMANTIC = ("native.order", "release.order", "identity.tsv", "coverage.json", "identity-proofs.json")


def compare(before, after):
    for name in SEMANTIC:
        need((before / name).read_bytes() == (after / name).read_bytes(), f"semantic bytes differ: {name}")
    old, new = [read(folder / "dependency-lock.json") for folder in (before, after)]
    for group in ("inputs", "tools"):
        def hashes(lock):
            return {key: row["sha256"] for key, row in lock[group].items()}
        need(hashes(old) == hashes(new), f"{group} hashes differ")
    a, b = old["modules"], new["modules"]
    need(a.keys() <= b.keys(), "locked source module removed")
    return {"semantic": {key: sha(after / key) for key in SEMANTIC},
            "added_modules": sorted(b.keys() - a.keys()),
            "changed_modules": sorted(key for key in a if a[key]["sha256"] != b[key]["sha256"])}


if __name__ == "__main__":
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("before", "after"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.before, args.after), sort_keys=True))
