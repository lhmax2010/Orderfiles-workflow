"""Execute one recoverable stage with pinned inputs and immutable attempt directories."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import mkdtemp
import zipfile

from profile import HERE, load
from provenance import artifact, descriptor, digest, need, read, sha, write

STAGES = ("preflight", "baseline", "train", "collect", "generate", "release", "validate", "report")
ROOT = HERE.parents[1]
FIXTURES = ("TRAIN", "HELD_OUT")
STATUSES = ("PASS", "NO-GO", "BLOCKED", "NOT_VALIDATED", "MISSING", "RUNNING", "STALE")
ERRORS = (ValueError, OSError, KeyError, TypeError, IndexError, subprocess.SubprocessError)


def vendor(scratch):
    configured = os.environ.get("ORDERFILE_PYELFTOOLS_WHEEL")
    wheel = Path(configured) if configured else ROOT / "third_party/pyelftools/pyelftools-0.32-py3-none-any.whl"
    need(wheel.is_file(), "set ORDERFILE_PYELFTOOLS_WHEEL to the approved offline wheel")
    need(sha(wheel) == "013df952a006db5e138b1edf6d8a68ecc50630adbd0d83a2d41e7f846163d738", "vendor wheel changed")
    directory = scratch / ".vendor-0.32"
    with (scratch / ".vendor.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with zipfile.ZipFile(wheel) as source:
            members = [n for n in source.namelist() if n.startswith("elftools/") and not n.endswith("/")]
            if not directory.exists():
                staging = Path(mkdtemp(dir=scratch))
                for key in members:
                    source.extract(key, staging)
                staging.rename(directory)
            need({p.relative_to(directory).as_posix() for p in directory.rglob("*") if p.is_file()} == set(members)
                 and all(sha(directory / key) == hashlib.sha256(source.read(key)).hexdigest() for key in members),
                 "extracted Python dependency differs")
    sys.path.insert(0, str(directory))
    os.environ["PYTHONPATH"] = str(directory)
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"


def where(root, route, stage):
    return root / ("shared" if stage in ("preflight", "baseline") else route) / stage


def state(folder):
    path = folder / "state.json"
    return read(path) if path.is_file() else {"status": "MISSING"}


def receipts(value):
    if isinstance(value, list):
        for item in value:
            yield from receipts(item)
    elif isinstance(value, dict):
        if {"path", "sha256"} <= value.keys():
            yield value
        else:
            for item in value.values():
                yield from receipts(item)


def count_output(stage, result):
    if stage in ("baseline", "train", "release"):
        return {"targets": len(result["links"]), "rpms": len(result["rpms"])}
    if stage == "generate":
        return {"ordered": sum(row["selection"] == "ORDERED" for row in result["targets"].values()),
                "targets": len(result["targets"])}
    if stage == "collect":
        return {scene: sum(len(row["processes"]) for row in result[scene]["runs"]) for scene in FIXTURES}
    if stage == "report":
        return {scene: sum(r["scene"] == scene and r["status"] == "MEASURED" for r in result["pages"])
                for scene in FIXTURES}
    return {}


def summary(root, routes, profile_hash):
    rows = []
    for route in routes:
        upstream = True
        key = state(where(root, route, "preflight")).get("key")
        for stage in STAGES:
            current = state(where(root, route, stage))
            status = current["status"]
            if status not in STATUSES:
                status = "BLOCKED"
            if status == "PASS" and (not upstream or current.get("profile") != profile_hash or current.get("key") != key):
                status = "STALE"
            counts = {k: v for k, v in current.get("counts", {}).items()
                      if k in ("targets", "rpms", "ordered", *FIXTURES) and type(v) is int and v >= 0}
            row = {"route": route, "stage": stage, "status": status, "counts": counts}
            if stage == "report" and status == "PASS":
                report = read(artifact(where(root, route, stage), current["result"]))
                row["pages"] = [{**{"fixture": item["scene"], "index": i},
                                 **{k: item[k] for k in ("observed", "known", "baseline_pages", "release_pages")
                                    if type(item.get(k)) is int and item[k] >= 0}}
                                for i, item in enumerate(report["pages"]) if item["scene"] in FIXTURES]
            rows.append(row)
            upstream = upstream and status == "PASS"
            key = digest([key, current.get("dependency_id")])
    return rows


def compare_reports(root, profile_hash):
    from pages import pages_for_layout

    routes = ("entry", "temporal")
    rows = summary(root, routes, profile_hash)
    if not all(r["status"] == "PASS" for r in rows):
        return
    def result(route, stage):
        folder = where(root, route, stage)
        return read(artifact(folder, state(folder)["result"]))
    base = result("entry", "baseline")
    variants = {route: result(route, "release") for route in routes}
    comparison = []
    for collector in routes:
        for row in result(collector, "report")["pages"]:
            output = {k: v for k, v in row.items() if k not in ("baseline_spans", "release_pages")}
            output["collector"] = collector
            if row["status"] == "MEASURED":
                name = row["target"]
                for variant, release in variants.items():
                    output[variant + "_pages"] = pages_for_layout(base["links"][name]["side"],
                        release["links"][name]["side"], row["baseline_spans"])
                need(output[collector + "_pages"] == row["release_pages"], "cross-report spans differ")
            comparison.append(output)
    write(root / "COMPARISON.json", {"status": "PASS", "pages": comparison})


def stage_action(stage, profile, site, route, lane, history, retained=None):
    from admission import check_site
    from build import build_stage
    from collect import device_stock_baseline, run_scene
    from workload import prepare
    from stages import check_generation_modes, generate, order_contract, page_stats, validate
    if stage == "preflight":
        return check_site(profile, site, lane, route)
    base = history.get("baseline", ({}, None))[0]
    if stage == "baseline":
        spec = history["preflight"][0]["checks"]["spec"]
        need(subprocess.check_output(["git", "-C", site["source"], "rev-parse", "HEAD"], text=True).strip()
             == spec["head"], "source changed after preflight")
        if retained:
            from build import recheck_baseline
            result = recheck_baseline(profile, site, retained, lane, spec["head"])
        else:
            result = build_stage(profile, site, lane, stage)
        result["workload_tools"] = prepare(profile, site, result, lane)
        if profile["collection"] == "device-sdb":
            result["oracle"] = device_stock_baseline(profile, site, result)
        else:
            result["oracle"] = {scene: run_scene(profile, site, result, lane, scene, "oracle") for scene in FIXTURES}
        exercised = set().union(*(set(r["observed"]) for r in result["oracle"]["TRAIN"]["runs"]))
        need(exercised, "TRAIN did not load any selected DSO")
        return result
    if stage in ("train", "release"):
        need(subprocess.check_output(["git", "-C", site["source"], "rev-parse", "HEAD"], text=True).strip()
             == base["source"], "source changed after Baseline")
    if stage == "train":
        return {**build_stage(profile, site, lane, route, base), "workload_tools": base["workload_tools"]}
    training, admission = history["train"]
    device = profile["collection"] == "device-sdb"
    if stage == "collect":
        binding, options = {}, {}
        if device:
            from collect import read_device_capture
            capture = read_device_capture(site, route)
            options["device_capture"] = capture
            binding = {"route": route, "training_sha256": digest(training), "device_capture": capture[0]}
        scenes = {scene: run_scene(profile, site, training, lane, scene, route,
                                   base["oracle"][scene]["stdout_sha256"], **options) for scene in FIXTURES}
        if device:
            need(all(result.get("device_capture") == binding["device_capture"] for result in scenes.values()),
                 "scene capture reference differs from the shared device receipt")
        return {"status": "PASS", **binding, **scenes}
    collected = history["collect"][0]
    if stage == "generate":
        result = generate(profile, admission, base, collected["TRAIN"], lane, route, site=site)
        if device:
            from stages import device_run_inputs
            result["device_run"] = device_run_inputs(route, training, collected)
        return result
    generated = history["generate"][0]
    if stage == "release":
        from core import Inputs, verify_generation
        from dependencies import dependency_lock
        orders, contracts = {}, {}
        for name, row in generated["targets"].items():
            if row["selection"] == "ORDERED":
                target = artifact(lane, row["target"])
                inputs = Inputs(target)
                check_generation_modes(profile, target, site, lambda ref: artifact(lane, ref))
                verify_generation(target.parent, inputs, dependency_lock(inputs))
                orders[name] = artifact(lane, row["order"])
                contracts[name] = order_contract(target, orders[name])
        binding = {}
        if device:
            from stages import device_run_inputs
            expected = device_run_inputs(route, training, collected)
            need(generated.get("device_run") == expected, "Generation used another training or collection receipt")
            binding["device_run"] = expected
        return {**build_stage(profile, site, lane, stage, base, orders), **binding, "order_contracts": contracts,
                "workload_tools": base["workload_tools"]}
    released = history["release"][0]
    if stage == "validate":
        return validate(profile, site, base, generated, released, lane, route=route, training=training, collected=collected)
    validation, path = history["validate"]
    binding = {}
    if device:
        from stages import device_report_inputs
        expected = device_report_inputs(profile, base, generated, released, route, training, collected)
        need(validation.get("inputs") == expected, "report inputs differ from validation")
        binding["inputs"] = expected
    return {"status": validation["status"], "validation": descriptor(path), **binding,
            "pages": page_stats(profile, base, admission, collected, released, lane, route, site=site)}


def execute(root, profile, site, route, stage, context, profile_hash, retry, reevaluate=False):
    lane = where(root, route, stage)
    lane.mkdir(parents=True, exist_ok=True)
    old = state(lane)
    history = {}
    key = context
    for step in STAGES[:STAGES.index(stage)]:
        parent = where(root, route, step)
        upstream = state(parent)
        need(upstream.get("key") == key and upstream["status"] in
             (("PASS", "NOT_VALIDATED") if step == "validate" and stage == "report" else ("PASS",)),
             f"requires current successful {step}")
        path = artifact(parent, upstream["result"])
        result = read(path)
        if step == "preflight" and stage != "baseline":
            need(route in result["routes"], "repeat preflight for the requested route")
        for row in receipts(result):
            artifact(path.parent, row)
        history[step] = result, path
        key = digest([key, upstream["dependency_id"]])
    if stage != "preflight" and old.get("status") == "PASS" and old.get("key") == key:
        kept = artifact(lane, old["result"])
        for row in receipts(read(kept)):
            artifact(kept.parent, row)
        return "PASS"
    builds = stage in ("baseline", "train", "release")
    attempts = old.get("build_attempts", 0) if old.get("key") == key else 0
    retained = None
    if reevaluate:
        need(stage == "baseline" and old["status"] == "BLOCKED" and old.get("profile") == profile_hash,
             "a blocked Baseline receipt is required")
        retained = Path(old["attempt"])
        need(retained.parent == lane and retained.resolve(strict=True).parent == lane.resolve(),
             "retained attempt outside the Baseline")
        replayable = ("compiler depfile target differs", "object compiled twice without independent TU identity",
                      "project archive needs thin-member evidence")
        if old.get("reason") in replayable:
            need((retained/"configuration-probes.json").is_file(), "missing retained native link inspection")
        else:
            proof = read(retained/"product-build-id-baseline.json")
            need(any(row["b"].get("reason") == "ordinary native driver plan failed" for row in proof.values()),
                 "retained Baseline was not blocked by an admitted evidence replay failure")
        attempts = max(attempts, old["build_attempts"])
        if old.get("repair"):
            artifact(lane, old["repair"])
            attempts = max(2, attempts)
    elif builds and attempts:
        need(attempts < 2 and retry is not None and retry.is_file() and retry.stat().st_size > 0,
             "a build retry needs a retained repair note and at most one prior attempt")
    run = Path(mkdtemp(prefix="attempt-", dir=lane))
    current = {"key": key, "profile": profile_hash, "status": "RUNNING", "attempt": str(run),
               "build_attempts": attempts + int(builds and not retained)}
    if retained:
        current["retained_attempt"] = str(retained)
    if retry:
        current["repair"] = descriptor(retry)
    write(lane / "state.json", current)
    try:
        result = stage_action(stage, profile, site, route, run, history, retained)
        path = run / "result.json"
        write(path, result)
        stable = result
        if stage == "preflight":
            stable = {**result, "checks": {k: v for k, v in result["checks"].items() if k != "resources"}}
        current["dependency_id"] = digest(stable)
        current.update(status=result["status"], result=descriptor(path), counts=count_output(stage, result),
                       reasons=result.get("reasons", {}))
    except ERRORS as error:
        if builds and not (run / "build-command.json").exists():
            current["build_attempts"] = attempts
        current.update(status="NO-GO" if stage == "preflight" else "BLOCKED", reason=str(error))
    write(lane / "state.json", current)
    return current["status"]


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.epilog = "Use orderfile-workflow selftest --site SITE before bootstrap."
    cli.add_argument("stage", choices=("bootstrap", *STAGES, "summary"))
    cli.add_argument("--profile", type=Path, required=True)
    cli.add_argument("--route", choices=("both", "entry", "temporal"), default="both")
    cli.add_argument("--state-dir", type=Path, default=Path(os.environ.get("ORDERFILE_SCRATCH", ".orderfile-runs")))
    cli.add_argument("--repair-note", type=Path)
    cli.add_argument("--reevaluate", action="store_true", help="check retained bootstrap or Baseline builds without GBS")
    args = cli.parse_args()
    if args.reevaluate and args.stage not in ("bootstrap", "baseline"):
        cli.error("--reevaluate requires bootstrap or baseline")
    try:
        need(sys.version_info[:2] in ((3, 10), (3, 11)), "use verified Python 3.10 or 3.11")
        p = args.profile.resolve(strict=True)
        profile = load(p)
        routes = ["entry", "temporal"] if args.route == "both" else [args.route]
        root = args.state_dir.resolve() / profile["package"] / sha(p)
        if args.stage == "summary":
            boot = state(root/"shared/bootstrap")
            counts = {key: boot["counts"][key] for key in ("ordinary_builds", "observation_builds", "ordinary_checkpoint_reused", "mtime_only_packages", "changed_mtime_fields", "frozen_rpms")
                      if type(boot.get("counts", {}).get(key)) is int and boot["counts"][key] >= 0}
            shared = root/"shared/bootstrap"
            for kind in ("ordinary", "observation"):
                counts["run_" + kind + "_builds"] = sum(1 for path in shared.glob("*/" + kind + "/try-*/build-command.json")
                                                        if path.is_file())
            print(json.dumps([{"stage":"bootstrap","status":boot["status"] if boot["status"] in STATUSES else "BLOCKED",
                               "counts":counts},
                              *summary(root, routes, sha(p))], ensure_ascii=False))
            return 0
        root.mkdir(parents=True, exist_ok=True)
        with (root / ".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            vendor(root)
            from admission import settings, ROLES, tool, required_roles
            try:
                site = settings()
            except ERRORS as error:
                site = {"site_error": str(error)}
            code = {str(path.relative_to(ROOT)): sha(path) for base in (ROOT / "workflow/generic", HERE,
                    ROOT / "workflow/vendor") for path in base.rglob("*") if path.is_file()
                    and "__pycache__" not in path.parts}
            context = digest([sha(p), site, code, sys.version, {k: os.environ.get("ORDERFILE_" + v)
                              for k, v in ROLES.items()}])
            from bootstrap import bootstrap, verify_freeze
            if args.stage == "bootstrap" or site.get("source") and Path(site["source"]).is_dir():
                source = Path(site["source"])
                head = subprocess.check_output(["git","-C", source,"rev-parse","HEAD"],text=True).strip()
                context = digest([context, head, sha(Path(site["gbs_conf"])), os.environ.get("ORDERFILE_SOURCE_RPM")])
            folder = root / "shared/bootstrap" / context
            if args.stage == "bootstrap":
                folder.mkdir(parents=True, exist_ok=True)
                status = {"status":"RUNNING"}
                write(folder/"state.json",status)
                try:
                    result = bootstrap(profile,site,folder,args.repair_note,args.reevaluate)
                    write(folder/"result.json",result)
                    status = {"status":"PASS","result":descriptor(folder/"result.json")}
                except ERRORS as error:
                    status = {"status":"NO-GO","reason":str(error)}
                counts = {f"{stage}_builds": len(list((folder/stage).glob("try-*/build-command.json")))
                          for stage in ("ordinary", "observation")}
                if (folder/"ordinary-checkpoint.json").exists():
                    counts["ordinary_checkpoint_reused"] = 1
                    frozen = artifact(folder, read(folder/"ordinary-checkpoint.json")["freeze"])
                else:
                    frozen = folder/"frozen/freeze.json"
                    if (folder/"stock-ordinary-reused.json").exists():
                        counts["ordinary_checkpoint_reused"] = 1
                if frozen.exists():
                    counts["frozen_rpms"] = len(read(frozen)["packages"])
                equivalence = folder/"equivalence.json"
                if equivalence.exists() and read(equivalence).get("status") == "PASS":
                    payloads = read(equivalence)["rpm_payloads"].values()
                    changed = [row["changed_mtime_fields"] for row in payloads if row.get("deviation") == "RPM_CPIO_MTIME_ONLY"]
                    counts.update(mtime_only_packages=len(changed), changed_mtime_fields=sum(changed))
                status["counts"] = counts
                write(folder/"state.json",status)
                write(root/"shared/bootstrap/state.json", {**status,"key":context,"profile":sha(p)})
                print(json.dumps({"stage":"bootstrap", **status}))
                return int(status["status"] != "PASS")
            status = state(folder)
            need(status["status"] == "PASS", "requires successful bootstrap for current source and configuration")
            from_bootstrap = read(artifact(folder,status["result"]))["site"]
            site.update(from_bootstrap)
            verify_freeze(artifact(folder, site["freeze"]))
            context = digest([context,status["result"]["sha256"]])
            failed = False
            for route in ([args.route] if args.stage == "preflight" else routes[:1] if args.stage == "baseline" else routes):
                folder = where(root, route, args.stage)
                try:
                    if args.stage != "preflight":
                        for role in required_roles(route,profile):
                            tool(site, role)
                    status = execute(root, profile, site, route, args.stage, context, sha(p), args.repair_note,
                                     args.reevaluate)
                except ERRORS as error:
                    folder.mkdir(parents=True, exist_ok=True)
                    old = state(folder)
                    status = "BLOCKED"
                    write(folder / "state.json", {**old, "status": status, "profile": sha(p),
                                                  "reason": str(error), "reasons": {}})
                current = state(where(root, route, args.stage))
                print(json.dumps({"route": route, "stage": args.stage, "status": status,
                                  "state": str(where(root, route, args.stage) / "state.json"),
                                  "reasons": current.get("reasons") or current.get("reason")}, ensure_ascii=False))
                failed |= status != "PASS"
            if args.stage == "report" and not failed:
                compare_reports(root, sha(p))
            return int(failed)
    except ERRORS as error:
        if args.stage == "summary":
            print(json.dumps([{"stage": "summary", "status": "BLOCKED"}]))
        else:
            print(f"BLOCKED {error}", file=sys.stderr)
        return 1
