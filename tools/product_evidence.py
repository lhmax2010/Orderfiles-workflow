"""Assemble validated product artifacts and scene-specific layout results for private review."""
import argparse
import fcntl
import os
from pathlib import Path
import sys

from cli import summary, state, where
from profile import load
from provenance import artifact, descriptor, need, read, sha, write


def publish():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--state-dir", type=Path, default=Path(os.environ.get("ORDERFILE_SCRATCH",".orderfile-runs")))
    args, _ = parser.parse_known_args(sys.argv[2:])
    profile = load(args.profile)
    key = sha(args.profile)
    root = args.state_dir.resolve()/profile["package"]/key
    with (root/".lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        routes = ("entry","temporal")
        if not all(r["status"]=="PASS" for r in summary(root,routes,key)):
            return
        def result(route, stage):
            directory = where(root,route,stage)
            return read(artifact(directory,state(directory)["result"]))
        product = {"status":"PASS","page_size":4096,"device":"NOT_MEASURED","performance":"NOT_MEASURED","routes":{}}
        for route in routes:
            release = result(route,"release")
            targets = {}
            validation = result(route,"validate")["targets"]
            for name, selected in result(route,"generate")["targets"].items():
                row = {"selection":selected["selection"]}
                if row["selection"]=="ORDERED":
                    target = artifact(root,selected["target"])
                    folder = target.parent/"generation"
                    order = artifact(root,selected["order"])
                    ranked = len(order.read_text().splitlines())
                    placed = validation[name]["layout"]["placed_ranks"]
                    need(placed==ranked and ranked>0,"incomplete validated placement")
                    exclusions = folder/"exclusions.json"
                    row.update(ranked=ranked,placed=placed,placement_percent=100*placed/ranked,
                               coverage=read(folder/"coverage.json"),
                               excluded_categories=read(exclusions)["categories"] if exclusions.exists() else {})
                else:
                    row["fallback_reason"] = selected["reason"]
                targets[name] = row
            product["routes"][route] = {"targets":targets,"rpms": {
                k: descriptor(artifact(root,v)) for k,v in release["rpms"].items()}}
        rows=read(root/"COMPARISON.json")["pages"]
        product["pages"]={scene:[row for row in rows if row["scene"]==scene] for scene in ("TRAIN","HELD_OUT")}
        write(root/"PRODUCT_REPORT.json",product)
