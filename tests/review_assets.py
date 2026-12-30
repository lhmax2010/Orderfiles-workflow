"""Run Kimi review mutations against retained GLib and phone publications."""
import argparse
from pathlib import Path
import shlex
import shutil
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "workflow/generic"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "workflow/v1"))
from elf_inventory import meson_installed_source
from profile import load as load_profile
from deployment import deployment_sections, unidentified_stock_pair
from exclusion_policy import apply_policy
from multi_dso import Load, unique_workloads, split_entry
from native_link import actual_order_scope, compare_native_closures, driver_args, require_no_icf, take_option
from provenance import artifact, read
from release_validator import archive_inputs, loader_provider
from semantic_regression import compare


def run(root, phone):
    rejects = TestCase().assertRaisesRegex
    release = root / "glib-r4b/g-release-1"
    logs = (release / "gbs.log").read_text()
    expected = {}
    for line in logs.splitlines():
        if "-Wl,--symbol-ordering-file=" in line:
            args = driver_args(shlex.split(line))
            output, = take_option(args, "-o")[0]
            order, = take_option(args, "--symbol-ordering-file")[0]
            mapping, = take_option(args, "-Map")[0]
            expected[output] = (order, mapping)
    assert len(expected) == 3
    actual_order_scope(logs, expected)
    split = logs.replace("-Wl,--symbol-ordering-file=", "-Wl,--symbol-ordering-file -Wl,")
    actual_order_scope(split, expected)
    with rejects(ValueError, "incorrect native link"):
        actual_order_scope(split + "\nclang -o helper -Wl,--symbol-ordering-file -Wl,x.order", expected)
    spec = read(root / "glib-r4b/g-admitted/manifest-v3.json")
    with rejects(ValueError, "duplicate"):
        unique_workloads([*spec["workloads"], dict(spec["workloads"][0], repetitions=2)])
    collection = artifact(root, spec["capture"])
    row = read(collection)["runs"][0]
    loader = artifact(collection.parent, row["loader"]).read_text()
    name, obs = next(iter(row["loads"].items()))
    init = next(line for line in loader.splitlines() if "calling init:" in line and line.endswith("/" + name))
    with rejects(ValueError, "loader"):
        loader_provider(loader + "\n" + init, name, Path(init.split("calling init:")[1].strip()))
    load = Load(name, obs["build_id"], obs["bias"], ())
    for bad in (Load("other", obs["build_id"], 0, ()), Load("other", "", 0, ())):
        with rejects(ValueError, "Build ID"):
            split_entry([], [load, bad], False)
    base = read(root / "glib-build-id-baseline/BASELINE_VALIDATION.json")["links"]
    valid = read(release / "VALIDATION.json")
    for soname, link in valid["links"].items():
        module = soname.split("-")[0][3:]
        source = artifact(root, base[soname]["closure"])
        dest = artifact(root, link["closure"])
        order = None
        if module in valid["generation"]:
            order = artifact(root, valid["generation"][module]["order"])
        with TemporaryDirectory() as tmp:
            if order:
                staged = Path(tmp) / (module + ".order")
                shutil.copyfile(order, staged)
                order = staged
            compare_native_closures(source, dest, order)
        args = archive_inputs(source)[1]
        with rejects(ValueError, "ICF"):
            require_no_icf([*args, "--icf=all"])
    stock = root / "glib-baseline-retry"
    directories = ("glib", "gobject", "gmodule", "gio")
    for linked in (stock / "link-evidence").glob("*/*.so.*"):
        unidentified_stock_pair(linked, stock / "extracted/usr/lib" / linked.name, directories)
    variant = root / "glib-r5-baseline"
    receipt = read(variant / "BASELINE_VALIDATION.json")
    log = (variant / "gbs.log").read_text()
    for name in ("libgio-2.0.so.0", "libglib-2.0.so.0"):
        link = receipt["links"][name]
        original = artifact(variant, link["elf"])
        installed = artifact(variant, link["packaged_elf"])
        options = dict(package="glib2", rpm_arch="arm", libdir="usr/lib", build_directories=directories,
                       packaged_filename=original.name + ".extension-kdbus")
        assert deployment_sections(original, installed, log, **options) == link["deployment"]
        targets = load_profile(Path(__file__).resolve().parents[1] / "workflow/v1/profiles/glib-kdbus.json")["targets"]
        target, = [t for t in targets if t["soname"] == name]
        outputs = {v["name"]: v["output"].replace("*", "glib2-2.80.5", 1) for v in target["variants"]}
        assert meson_installed_source(installed, outputs, log, "usr/lib") == "kdbus"
        with rejects(ValueError, "ambiguous|unregistered"):
            meson_installed_source(installed, outputs, log.replace(" + mv ", " + omitted "), "usr/lib")
    proof = read(phone / "identity-proofs.json")
    token = next(key for key in proof if key.startswith("@alias-v1:"))
    with rejects(ValueError, "unsupported alias group"):
        apply_policy(None, [(token, token, "PROVEN_ALIAS_GROUP", "")], {}, {token: proof[token]})
    with TemporaryDirectory() as tmp:
        altered = Path(tmp) / "generation"
        shutil.copytree(phone, altered)
        with (altered / "identity.tsv").open("ab") as stream:
            stream.write(b"\n")
        with rejects(ValueError, "semantic bytes differ"):
            compare(phone, altered)
    print("PASS P1-01..04 P2-01..02; real native closures, auxiliary link and provider mutations")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("phone_generation", type=Path)
    args = parser.parse_args()
    run(args.root, args.phone_generation)
