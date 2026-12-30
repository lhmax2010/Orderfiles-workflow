"""Exercise the real launcher, scope, Build ID deviation and native closure on AArch64."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "workflow/v1"), str(ROOT / "workflow/generic")]
from unittest import TestCase
from build import verify_link_targets
from identity import image
from native_link import compare_native_closures
from provenance import need, read, sha, write


def probe(clang, lld, folder):
    name = "libprobe.so"
    (folder / "probe.c").write_text("int cold(void){return 1;} int hot(void){return 2;}\n")
    subprocess.run([clang, "--target=aarch64-linux-gnu", "-fPIC", "-ffunction-sections", "-c",
                    "probe.c", "-o", "probe.o"], cwd=folder, check=True)
    order = folder / "probe.order"
    order.write_text("hot\ncold\n")
    config = folder / "config.json"
    evidence = folder / "evidence"
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "ORDERFILE_LINK_CONFIG": str(config)}
    target = {"soname": name, "installed_variant": "ordinary",
              "variants": [{"name": "ordinary", "output": name}]}
    for stage in ("baseline", "release"):
        write(config, {"build_root": str(folder), "lld": str(lld), "lld_sha256": sha(lld),
                       "stage": stage, "evidence": str(evidence), "targets": [target],
                       "exclude": False, "orders": {name: str(order)}})
        for output in (name, "helper.so"):
            subprocess.run([ROOT / "workflow/v1/ld-wrapper", "-shared", "-soname", output, "probe.o",
                            "-o", output], cwd=folder, env=env, check=True)
        records = [read(p) for p in evidence.glob("*.json")]
        need(len(records) == 2 and all(r["exit"] == 0 for r in records), "missing native link")
        expected = {name: order} if stage == "release" else {}
        verify_link_targets(records, [target], folder, expected)
        helper, = [r for r in records if r["output"] == "helper.so"]
        rogue = {**helper, "actual_argv": [*helper["actual_argv"], "--symbol-ordering-file", str(order)]}
        with TestCase().assertRaisesRegex(ValueError, "outside"):
            verify_link_targets([*records, rogue], [target], folder, expected)
        for row in records:
            uses_order = any("symbol-ordering-file" in arg for arg in row["actual_argv"])
            need(uses_order == (stage == "release" and row["output"] == name), "auxiliary order leak")
        need(image(folder / name, 3, "aarch64")[0], "missing injected Build ID")
        shutil.copyfile(evidence / name / "link.tar", folder / (stage + ".tar"))
        evidence.rename(folder / stage)
    count = compare_native_closures(folder / "baseline.tar", folder / "release.tar", order)
    print(json.dumps({"architecture": "aarch64", "native_links": 4, "closure_inputs": count,
                      "veneer": "NOT_VALIDATED", "bti_pac": "NOT_VALIDATED", "eh_frame": "NOT_VALIDATED"}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("clang", type=Path)
    parser.add_argument("lld", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as temp:
        probe(args.clang.resolve(), args.lld.absolute(), Path(temp))
