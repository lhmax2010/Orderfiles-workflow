"""Carry forward accepted gates after an isolated change inside build_stage."""
import argparse
import ast
import fcntl
import hashlib
import os
from pathlib import Path
import subprocess
import sys

from cli import ROOT, artifact, digest, need, read, sha, state, vendor, write
from profile import load


def upstream_tree(source):
    module = ast.parse(source)
    # These functions are reached only after the accepted bootstrap and preflight.
    phases = {"build_stage", "build_side", "verify_built_stage"}
    module.body = [n for n in module.body if not (isinstance(n, ast.FunctionDef) and n.name in phases)]
    return ast.dump(module)


def build_inputs(source):
    """Everything in build_stage up to and including the actual GBS invocation."""
    module = ast.parse(source)
    fn, = [n for n in module.body if isinstance(n, ast.FunctionDef) and n.name == "build_stage"]
    calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
             and n.func.attr == "run" and n.args and isinstance(n.args[0], ast.Name) and n.args[0].id == "args"]
    need(len(calls) == 1, "cannot locate unique GBS launch")
    return source.splitlines()[fn.lineno - 1:calls[0].end_lineno]


def resume(argv):
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--repair-from", required=True)
    parser.add_argument("--verify-built", action="store_true")
    args, rest = parser.parse_known_args(argv)
    profile = args.profile.resolve(strict=True)
    package = load(profile)["package"]
    root = args.state_dir.resolve() / package / sha(profile)
    revision = subprocess.check_output(["git", "-C", ROOT, "rev-parse", "--verify", "--end-of-options",
                                        args.repair_from + "^{commit}"], text=True).strip()
    with (root / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        vendor(root)
        from admission import settings, ROLES, required_roles, tool
        site = settings()
        current = {str(p.relative_to(ROOT)): sha(p)
                   for folder in ("workflow/generic", "workflow/v1", "workflow/vendor")
                   for p in (ROOT / folder).rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        name = "workflow/v1/build.py"
        old_source = subprocess.check_output(["git", "-C", ROOT, "show", revision + ":" + name])
        need(upstream_tree(old_source) == upstream_tree((ROOT/name).read_bytes()),
             "repair modifies code outside build_stage")
        previous = {**current, name: hashlib.sha256(old_source).hexdigest()}
        def key(code):
            env = {k: os.environ.get("ORDERFILE_" + v) for k, v in ROLES.items()}
            context = digest([sha(profile), site, code, sys.version, env])
            head = subprocess.check_output(["git", "-C", site["source"], "rev-parse", "HEAD"], text=True).strip()
            need(not subprocess.check_output(["git","-C",site["source"],"status","--porcelain"]),
                 "dirty source checkout")
            return digest([context, head, sha(Path(site["gbs_conf"])), os.environ.get("ORDERFILE_SOURCE_RPM")])
        old, new = key(previous), key(current)
        need(old != new, "no baseline repair to apply")
        boot = root / "shared/bootstrap"
        prior = state(boot / old)
        need(prior["status"] == "PASS", "upstream code, tools, source or site differs from accepted bootstrap")
        artifact(boot / old, prior["result"])
        before, after = [digest([k, prior["result"]["sha256"]]) for k in (old, new)]
        pre = root / "shared/preflight"
        gate = state(pre)
        need(gate["key"] in (before, after) and gate["status"] == "PASS", "requires accepted original preflight")
        result = read(artifact(pre, gate["result"]))
        stable = {**result, "checks": {k:v for k,v in result["checks"].items() if k != "resources"}}
        need(result["status"] == "PASS" and set(result["routes"]) == {"entry","temporal"}
             and digest(stable) == gate["dependency_id"], "both accepted preflight routes required")
        lane = root / "shared/baseline"
        baseline = state(lane)
        old_key, new_key = [digest([k, gate["dependency_id"]]) for k in (before,after)]
        need(baseline.get("key") in (old_key, new_key) and baseline["status"] in ("BLOCKED","RUNNING"),
             "expected interrupted baseline from verified gates")
        proof = {"previous_context": old, "current_context": new, "repair_from": revision,
                 "previous_build_module": previous[name], "current_build_module": current[name]}
        if args.verify_built:
            # Only replay verification when the build returned successfully and reached build_side.
            need(build_inputs(old_source) == build_inputs((ROOT/name).read_bytes()),
                 "GBS invocation or build setup changed")
            need(baseline["status"] == "BLOCKED" and (baseline.get("reason") == "project input has no captured TU"
                 or baseline.get("built_attempt") and baseline.get("upstream_reuse", {}).get("current_context") == old),
                 "missing successful GBS and translation-unit verification checkpoint")
            built = Path(baseline.get("built_attempt", baseline["attempt"])).resolve(strict=True)
            need(built.parent == lane, "baseline attempt outside stage")
            command = read(built / "build-command.json")
            need(command["source_commit"] == result["checks"]["spec"]["head"] and
                 command["product_spec"]["sha256"] == result["checks"]["spec"]["spec"]["sha256"],
                 "baseline command source differs from preflight")
            artifact(built, command["product_spec"])
            artifact(built, command["staged_spec"])
            need("info: generated RPM packages can be found from local repo:" in
                 (built/"gbs.log").read_text(errors="replace").splitlines(), "GBS completion unavailable")
        prefix = boot / new
        prefix.mkdir(exist_ok=True)
        write(prefix / "upstream-reuse.json", proof)
        write(prefix / "state.json", {**prior,"upstream_reuse":proof})
        write(boot / "state.json", {**prior,"key":new,"profile":sha(profile),"upstream_reuse":proof})
        write(pre / "state.json", {**gate,"key":after,"upstream_reuse":proof})
        attempts = baseline["build_attempts"]
        if baseline["status"] == "RUNNING" and not (Path(baseline["attempt"]) / "build-command.json").exists():
            attempts -= 1
        need(0 <= attempts < 2, "baseline GBS retry limit reached")
        write(lane / "state.json", {**baseline,"status":"BLOCKED","key":new_key,
                                    "build_attempts":attempts,"upstream_reuse":proof})
        if args.verify_built:
            from tempfile import mkdtemp
            from cli import count_output, FIXTURES, receipts
            from build import verify_built_stage
            from bootstrap import verify_freeze
            from collect import run_scene
            from workload import prepare
            from provenance import descriptor
            out = Path(mkdtemp(prefix="verify-built-", dir=lane))
            current_state = {**state(lane), "built_attempt":str(built), "attempt":str(out), "status":"RUNNING"}
            write(lane / "state.json", current_state)
            try:
                site.update(read(artifact(boot / old, prior["result"]))["site"])
                verify_freeze(artifact(built, site["freeze"]))
                for item in receipts(result):
                    artifact(pre, item)
                p = load(profile)
                for role in required_roles("both", p):
                    tool(site, role)
                value = verify_built_stage(p, site, built, out, "baseline", {}, None, command["source_commit"])
                value["workload_tools"] = prepare(p, site, value, out)
                value["oracle"] = {scene:run_scene(p, site, value, out, scene, "oracle") for scene in FIXTURES}
                need(any(run["observed"] for run in value["oracle"]["TRAIN"]["runs"]),
                     "TRAIN did not load any selected DSO")
                store = out / "result.json"
                write(store, value)
                current_state.update(status="PASS", result=descriptor(store), counts=count_output("baseline",value),
                                     dependency_id=digest(value))
                current_state.pop("reason",None)
            except Exception as error:
                current_state.update(status="BLOCKED", reason=str(error))
                raise
            finally:
                write(lane / "state.json", current_state)
            print("Baseline PASS (retained GBS)")
            return None
    return ["--profile", str(profile), "--state-dir", str(args.state_dir), *rest]
