"""Release entry points for private site adapters and offline naming evidence."""

import argparse
import importlib.util
from pathlib import Path

from physical import run_abba, run_in_boot, train
from provenance import artifact, descriptor, need, read, write


def load_site(path, settings):
    spec = importlib.util.spec_from_file_location("orderfile_site_adapter", path.resolve(strict=True))
    need(spec and spec.loader, "site adapter is not a Python module")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.adapter(settings)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("train", "abba", "in-boot", "recover", "naming-plan", "prove-naming",
                                         "sign-device", "verify-build-id", "validate-release-native",
                                         "deploy-device-release", "report-device-release", "verify-in-boot", "prepare-device-handoff"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--adapter", type=Path)
    parser.add_argument("--site", type=Path)
    parser.add_argument("--site-approvals", type=Path, help="verify-build-id: independent retained site approval record")
    parser.add_argument("--site-approvals-sha256", help="verify-build-id: approved digest of that record")
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--scratch", type=Path, help="use the generation scratch and its approved offline dependency")
    parser.add_argument("--receipt", type=Path, help="verified candidate deployment and restoration receipt")
    parser.add_argument("--arm", action="append")
    parser.add_argument("--namespace", help="with sign-device, publish into an existing catalogue at --output")
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--smoke", action="store_true", help="two arms, one cold and two hot trials per boot")
    args = parser.parse_args(argv)
    if args.smoke and args.mode != "in-boot":
        parser.error("--smoke is for in-boot only")
    if args.mode == "prepare-device-handoff":
        from cli import vendor
        from device_handoff import prepare_device_handoff
        need(args.plan and args.receipt and args.scratch, "handoff needs a pinned plan, capture and scratch")
        vendor(args.scratch)
        prepare_device_handoff(args.plan, args.receipt, args.output)
        return 0
    if args.mode == "verify-in-boot":
        from measurement_gate import verify_in_boot
        print(f"{verify_in_boot(args.output)} in-boot samples PASS")
        return 0
    if args.mode in ("naming-plan", "prove-naming"):
        need(args.plan is not None, "naming proof needs an explicit object manifest")
        from unique_linkage import DEVIATION, FLAG, prove_deviation, scoped_objects
        plan = read(args.plan)
        if args.mode == "naming-plan":
            scope = scoped_objects(plan["before_links"], plan["targets"])
            write(args.output, {"deviation": DEVIATION, "objects": sorted(scope),
                                "flags_by_target": {name: [FLAG] for name in sorted(plan["targets"])}})
            return 0
        base = args.plan.parent
        previous, current = ({name: artifact(base, ref) for name, ref in plan[k].items()}
                             for k in ("before_elf", "after_elf"))
        evidence = prove_deviation(base, plan["before_compile"], plan["after_compile"], plan["before_links"],
                                   plan["after_links"], plan["targets"], previous, current,
                                   before_native=plan.get("before_native"), after_native=plan.get("after_native"),
                                   architecture=plan.get("architecture", "armv7l"))
        write(args.output, evidence)
        return 0
    if args.mode == "verify-build-id":
        if not (args.plan and args.site_approvals and args.site_approvals_sha256):
            parser.error("verify-build-id requires --plan, --site-approvals and --site-approvals-sha256")
        from cli import vendor
        from retained_build_id import verify_retained
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            vendor(Path(tmp))
            try:
                report = verify_retained(args.plan, args.output, args.site_approvals, args.site_approvals_sha256)
            except ValueError as error:
                parser.exit(1, f"verify-build-id: {error}\n")
        return 0 if report["status"] == "PASS" else 1
    if args.mode in ("sign-device", "validate-release-native", "report-device-release"):
        need(args.plan is not None, "an explicit Release input plan is required")
        from cli import vendor
        from signing import sign
        from release_device import native_release, report_release
        from tempfile import TemporaryDirectory

        def run(scratch):
            vendor(scratch)
            if args.mode == "sign-device":
                sign(args.plan, args.output, namespace=args.namespace)
            elif args.mode == "validate-release-native":
                native_release(args.plan, args.output)
            else:
                need(args.receipt is not None, "a device deployment and restoration receipt is required")
                report_release(args.plan, args.receipt, args.output)

        if args.scratch is not None:
            run(args.scratch.resolve(strict=True))
            return 0
        with TemporaryDirectory() as tmp:
            run(Path(tmp))
        return 0
    need(args.adapter is not None and args.site is not None, "a private site and explicit site adapter are required")
    settings = read(args.site)
    locks = tuple(Path(name).resolve(strict=True) for name in settings["device_locks"])
    need(len(locks) == 2 and len({(p.stat().st_dev, p.stat().st_ino) for p in locks}) == 2,
         "two distinct, explicit device lock files are required")
    from recovery import RELEASE_RECOVERY_KEYS, recover, run_guarded
    state = Path(settings["device_recovery_state"])
    need(state.is_absolute() and state.parent.is_dir() and not state.is_symlink()
         and not state.is_relative_to(args.output.absolute()), "use a durable private recovery state outside the run directory")
    if args.mode == "recover":
        recover(lambda: load_site(args.adapter, settings), state, locks, settings["serial"], args.output)
        return 0

    plan_pin = descriptor(args.plan) if args.plan else None
    if args.mode == "train":
        need(args.plan is not None, "training requires a verified collection plan")
        plan = read(args.plan)
    if args.mode == "deploy-device-release":
        from release_device import capture_candidate, deployment_plan
        need(args.plan is not None, "candidate deployment requires a checked Release plan")
        deploy = deployment_plan(args.plan, settings["stock"])
    arms = tuple(args.arm or ("A", "G", "N", "A2"))
    need(len(set(arms)) == len(arms) and all(arm in ("A", "G", "N", "A2") for arm in arms),
         "invalid or repeated measurement arm")

    def run(bind):
        adapter = load_site(args.adapter, settings)
        if args.mode == "train":
            return train(adapter, plan, args.output, (), bind_recovery=bind)
        if args.mode == "deploy-device-release":
            receipt = capture_candidate(adapter, deploy, args.output, bind_recovery=bind)
            write(args.output/"device-release.json", receipt)
            return receipt
        if args.mode == "abba":
            return run_abba(adapter, args.output, (), display_mode=settings["display_mode"], bind_recovery=bind)
        return run_in_boot(adapter, args.output, (), arms, trials=args.trials, smoke=args.smoke, bind_recovery=bind)

    derived = ({**{key: deploy[key] for key in RELEASE_RECOVERY_KEYS}, "release_recovery": True}
               if args.mode == "deploy-device-release" else None)
    run_guarded(state, locks, settings["serial"], args.mode, args.output, args.plan, run, derived=derived, plan_pin=plan_pin)
    return 0
