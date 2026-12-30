"""GBS layout replay of an admitted single-DSO publication."""
import argparse
from contextlib import ExitStack, contextmanager
import fcntl
import os
from pathlib import Path
import subprocess

from core import Inputs, verify_generation
from gbs_package import checked_resources
from dependencies import dependency_lock
from package_inputs import package_inputs
from provenance import descriptor, need, sha, write
from release_validator import archive_inputs, response_policy


@contextmanager
def host_locks(paths, *, nonblocking=False):
    resolved = tuple(path.resolve(strict=True) for path in paths)
    need(resolved and len({(p.stat().st_dev, p.stat().st_ino) for p in resolved}) == len(resolved),
         "explicit, distinct existing host lock files are required")
    with ExitStack() as stack:
        for path in resolved:
            lock = stack.enter_context(path.open("rb"))
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0))
            except BlockingIOError as error:
                raise ValueError(f"shared lock is busy: {path}") from error
        yield


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("package", "generation", "lane", "gbs-config"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--rpm-cache", type=Path)
    parser.add_argument("--offline-repo", type=Path)
    parser.add_argument("--offline-buildconf", type=Path)
    parser.add_argument("--lock", type=Path, action="append", required=True)
    parser.add_argument("--nonblocking-lock", action="store_true", help="fail if either shared host lock is busy")
    parser.add_argument("--shared-warning-assets", type=Path,
                        help="Quarantine candidate diagnostics, then require exact shared-input proof and the full oracle")
    parsed = parser.parse_args()
    package, generation, lane = (p.resolve() for p in (parsed.package, parsed.generation, parsed.lane))
    manifest, contract = package_inputs(package)
    inputs = Inputs(manifest, package=package)
    policy = contract.get("release_validation")
    need(not parsed.shared_warning_assets or parsed.nonblocking_lock, "warning proof requires resource admission")
    need(policy and parsed.gbs_config.is_file(), "explicit validated deployment and GBS configuration required")
    _, arguments, _ = archive_inputs(inputs.closure)
    response_policy(arguments, policy["link_policy"])
    verification = dependency_lock(inputs)
    receipt, published = verify_generation(generation, inputs, verification)
    bash = Path(__file__).resolve().parents[2]/"workflow/generic/gbs-layout/build-layout.sh"
    environment = dict(os.environ)
    for name in ("GBS_REFERENCE_CACHE", "ORDERFILE_CAPTURED_DEFAULTS", "ORDERFILE_LLD_SHA256", "ORDERFILE_SONAME",
                 "ORDERFILE_INSTALL_DIR", "GBS_CONF", "GBS_OFFLINE_REPO", "GBS_OFFLINE_BUILDCONF",
                 "ORDERFILE_VERIFY_WARNINGS_ON_HOST"):
        environment.pop(name, None)
    environment.update(GBS_CONF=str(parsed.gbs_config.resolve()), ORDERFILE_SONAME=inputs.name,
                       ORDERFILE_INSTALL_DIR=str(Path(contract["install_path"]).parent),
                       ORDERFILE_LLD_SHA256=policy["lld_sha256"],
                       ORDERFILE_CAPTURED_DEFAULTS=str(int(policy["link_policy"] == "captured-defaults")))
    need(bool(parsed.offline_repo)==bool(parsed.offline_buildconf) and
         not (parsed.offline_repo and parsed.rpm_cache), "conflicting GBS dependency inputs")
    if parsed.offline_repo:
        environment.update(GBS_OFFLINE_REPO=str(parsed.offline_repo.resolve(strict=True)),
                           GBS_OFFLINE_BUILDCONF=str(parsed.offline_buildconf.resolve(strict=True)))
    if parsed.rpm_cache:
        environment["GBS_REFERENCE_CACHE"] = str(parsed.rpm_cache.resolve(strict=True))
    if parsed.shared_warning_assets:
        environment["ORDERFILE_VERIFY_WARNINGS_ON_HOST"] = "1"
    order = generation/"generation/release.order"
    extra = {}
    with host_locks(parsed.lock, nonblocking=parsed.nonblocking_lock):
        if parsed.nonblocking_lock:
            write(lane.parent / "replay-resources.json", checked_resources(lane.parent))
        subprocess.run(["bash", bash, lane, inputs.closure, order, inputs.release["elf"], sha(inputs.closure)],
                       check=True, env=environment)
        if parsed.shared_warning_assets:
            from release_validator import validate
            validated = lane / "validated"
            validate(package, generation, lane / "rpms", validated, parsed.shared_warning_assets.resolve(strict=True),
                     prove_shared_warnings=True)
            extra["validation"] = descriptor(validated / "VALIDATION.json")
    reopened = inputs.reopen()
    need(verify_generation(generation, reopened, dependency_lock(reopened))[1] == published
         and sha(order) == receipt["outputs"]["release.order"], "publication changed during GBS replay")
    write(lane/"PUBLICATION.json", {"generation_sha256": published, "order_sha256": sha(order),
                                  "gbs_config_sha256": sha(parsed.gbs_config),
                                  "policy": policy["link_policy"], "lld_sha256": policy["lld_sha256"], **extra})


if __name__ == "__main__":
    main()
