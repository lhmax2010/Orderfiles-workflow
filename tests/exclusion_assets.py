"""Check the fail-closed exclusions against real GLib Map and capture receipts."""
import argparse
from pathlib import Path
import sys
from tempfile import TemporaryDirectory


def rejects(action, message):
    try:
        action()
    except ValueError as error:
        if message not in str(error):
            raise
        print("REJECTED", str(error))
        return
    raise AssertionError(f"bad R4b data passed: {message}")


def run(root):
    from exclusion_policy import coverage_gate, map_ranks, sections_for_order, validate_placement
    from identity import parse_map
    from multi_dso import check_manifest
    from provenance import read

    g = root/"g-admitted"
    _, _, libraries = check_manifest(g/"manifest-v3.json")
    library = libraries["libglib-2.0.so.0"]
    published = g/"generation/libglib-2.0.so.0/generation-run/generation"
    order = (published/"release.order").read_text().splitlines()
    policy = read(published/"exclusions.json")
    excluded = policy["excluded"]
    witness = next(row for row in excluded if row["name"] == "array_free")
    assert len(witness["release_map_sections"]) > 1
    assert len(sections_for_order(order, map_ranks(library.release, set(order)))) == len(order)
    rejects(lambda: sections_for_order(["array_free"], map_ranks(library.release, {"array_free"})),
            "ranked name has no unique Release input section")
    rejects(lambda: coverage_gate(excluded, 50), "non-inline exclusions exceed 2%")
    unknown = [{**witness, "classification": "UNKNOWN"}]
    rejects(lambda: coverage_gate(unknown, policy["observed"]), "excluded identity is UNKNOWN")
    rejects(lambda: validate_placement(library.release, library.release, [*order, "array_free"], excluded),
            "excluded name was assigned a rank")
    print("PASS GLib real-asset-derived negatives 4/4")

    validation = root/"g-release-1/VALIDATION.json"
    if validation.is_file():
        actual = read(validation)["links"][library.name]
        source = Path(actual["map"]["path"])
        placement = validate_placement(library.release, {"map": source}, order, excluded)
        assert placement["placed"] == len(order)
        rows = parse_map(source.read_text())
        position, = [row for row in rows.values() if row.output == ".text" and
                     any(n == order[0] for n, _, _ in row.symbols)]
        lines = source.read_text().splitlines(keepends=True)
        addr = position.address
        # Derive an adversarial alias row using the address of a real ranked
        # section. The published Orderfile remains byte-identical.
        lines.insert(position.row, f"{addr:8x} {addr:8x} {0:8x} {1:5d}{' '*17}array_free\n")
        with TemporaryDirectory(prefix="rank-negative.") as scratch:
            forged = Path(scratch)/"link.map"
            forged.write_text("".join(lines))
            rejects(lambda: validate_placement(library.release, {"map": forged}, order, excluded),
                    "an excluded name shares a ranked input section")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("root", type=Path)
    args = cli.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"workflow/generic"))
    run(args.root)
