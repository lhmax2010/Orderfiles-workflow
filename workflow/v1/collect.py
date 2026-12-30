"""Bind workload results and flushed profiles to observed processes and ELF identities."""
from contextlib import ExitStack, contextmanager
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess

from admission import guest_file
from build import installed_path
from capture import observe_profile
from elf_inventory import soname
from identity import ELF
from injection import GUEST
from multi_dso import Load, split_entry_files
from package_capture import environment
from rootfs import sandbox, union_args
from provenance import artifact, descriptor, digest, need, read, sha, write, parse_json


@contextmanager
def device_lock(*paths, blocking=False):
    """Acquire both board leases in the declared order before SDB."""
    with ExitStack() as leases:
        acquired = []
        for path in paths:
            stream = leases.enter_context(Path(path).open("a"))
            try:
                fcntl.flock(stream, fcntl.LOCK_EX if blocking else fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise ValueError(f"device lock busy: {path}") from error
            owned = os.fstat(stream.fileno())
            current = os.stat(path)
            need((owned.st_dev, owned.st_ino) == (current.st_dev, current.st_ino),
                 f"device lock changed while waiting: {path}")
            acquired.append({"path": str(path), "device": owned.st_dev, "inode": owned.st_ino})
        yield acquired


def check_device_restoration(before, after):
    stock = {k: v for k, v in before.items() if k != "boot_id"}
    restored = {k: v for k, v in after.items() if k != "boot_id"}
    from device_sdb import check_mount, mount_options
    if "root_mount_line" in before:
        check_mount(after, mount_options(before["root_mount_line"]))
    else:
        need(before["root_mount"] == "ro", "legacy stock receipt requires a ro mount")
    if "privilege_checker" in stock or "privilege_checker" in restored:
        from privilege_boot import admitted
        for state, recorded in ((stock, before), (restored, after)):
            proof = state.pop("privilege_checker")
            need(proof["boot_id"] == recorded["boot_id"] and proof["failed_units"] == state.pop("failed_units")
                 and admitted(proof) == proof["status"] == state.pop("failed_unit_policy"),
                 "stock boot privilege proof differs")
    need(stock == restored and before["uid"] == 5001
         and before["boot_id"] != after["boot_id"], "DEVICE_STOCK_RESTORE_MISMATCH")


def device_stock_baseline(profile, site, build):
    """Bind A to the actual stock observation instead of emulating a device UI."""
    stock = site["device_stock"]
    need(stock["coverage"] == "M0_STOCK_APPS_OBSERVED"
         and {t["soname"] for t in profile["targets"]} == stock["elf_sha256"].keys(),
         "device stock reference is incomplete")
    for name, link in build["links"].items():
        elf = artifact(Path(site["assets"]), link["packaged_elf"])
        deviation = build.get("build_id_deviation", {}).get(name)
        if deviation:
            need(all(deviation[key]["status"] == "PASS" for key in ("a", "b", "c", "baseline_policy"))
                 and deviation["a"]["stock_packaged_sha256"] == stock["elf_sha256"][name],
                 "DEVICE_BASELINE_BUILD_ID_DEVIATION_UNPROVEN: " + name)
        else:
            need(sha(elf) == stock["elf_sha256"][name], "DEVICE_BASELINE_ELF_DIFFERS: " + name)
    apps = [app["app_id"] for app in stock["apps"]]
    for app in stock["apps"]:
        log = artifact(Path(site["assets"]), app["evidence"]).read_text()
        need(app["app_id"] + ":Application:" in log and "eglSwapBuffers finished." in log
             and "[WL_BUFFER_CREATE]" in log, "stock app has no render/commit evidence")
    return {scene: {"stdout_sha256": digest(sorted(apps)),
                    "runs": [{"observed": sorted(build["links"])}], "stock_reference": stock}
            for scene in ("TRAIN", "HELD_OUT")}


def device_round(transport, plan, folder, *, installed=None, resumed_boot=None, retained=None, bind_recovery=None):
    """Run one device-sdb round with a recovery receipt even on training failure.

    The transport owns scoped SDB commands and durable backups. Only a complete
    stock verification can produce a receipt consumable by the profile reader.
    """
    route = plan["route"]
    need(route in ("entry", "temporal"), "invalid device collection route")
    need(sum(item is not None for item in (installed, resumed_boot, retained)) <= 1,
         "ambiguous interrupted installation state")
    if installed is None and resumed_boot is None and retained is None:
        folder.mkdir(exist_ok=False)
        before = transport.admit_and_backup(plan, folder)
        write(folder / "stock-before.json", before)
        if bind_recovery:
            bind_recovery(stock=folder/"stock-before.json", backup=folder/"device-recovery.json",
                          inventory=folder/"rpm-file-inventory.json")
    else:
        before = read(folder / "stock-before.json")
    from device_sdb import DeviceCheckError, DeviceIdentityError, DeviceUnexpectedBoot, ProfileRootOffError, SdbMutationError
    from device_licenses import LicenseGateError

    capture = None
    stop_device = False

    def preserve_root_failure(error):
        write(folder/"check-tool-failed.json", {"reason": str(error), "preserved": True, "root_window": error.receipt,
                                              "recovery_directory": transport.base,
                                              "boot_id": error.receipt.get("boot_after", error.receipt["boot_id"])})

    try:
        if retained is not None:
            transport.training_boot = retained["boot_id"]
            transport.profile_environment()
            transport.record_boot(folder, "before retained training", transport.training_boot)
            transport.check_instrumented_boot(folder)
            transport.check_smack_journal(folder, "instrumented-startup")
        elif resumed_boot is not None:
            transport.finish_install(before, folder, resumed_boot=resumed_boot)
        elif installed is None:
            transport.install_and_reboot(plan, before, folder)
        else:
            transport.license_cleanup.finish(transport.sdb, folder, "instrumented", before["boot_id"], installed)
            transport.finish_install(before, folder)
        capture = (transport.train_and_pull(plan, folder, retained=retained) if retained is not None
                   else transport.train_and_pull(plan, folder))
    except ProfileRootOffError as error:
        stop_device = True
        preserve_root_failure(error)
        raise
    except DeviceCheckError as error:
        try:
            health = transport.confirm_healthy_after_tool_failure(folder)
        except ProfileRootOffError as off_error:
            stop_device = True
            preserve_root_failure(off_error)
            raise
        except DeviceIdentityError:
            stop_device = True
            raise
        except (ValueError, OSError, subprocess.SubprocessError) as health_error:
            write(folder/"check-tool-failed.json", {"reason": str(error), "healthy": False,
                                                  "health_error": str(health_error), "preserved": False})
            raise health_error from error
        else:
            stop_device = True
            write(folder/"check-tool-failed.json", {"reason": str(error), "healthy": True, "preserved": True, **health})
            raise
    except (DeviceIdentityError, LicenseGateError, SdbMutationError):
        stop_device = True
        raise
    finally:
        if not stop_device:
            try:
                restored = transport.restore_and_verify(plan, before, folder)
                write(folder / "restoration.json", restored)
                check_device_restoration(before, restored)
            except BaseException as error:
                write(folder / "restoration-failed.json", {"reason": str(error)})
                raise
    if getattr(transport, "unexpected_boot", False):
        raise DeviceUnexpectedBoot("unexpected boot invalidated the capture; stock restored")
    if getattr(transport, "unexpected_remount", False):
        from device_sdb import DeviceTargetError
        raise DeviceTargetError("an unattributed remount invalidated the capture; stock restored")
    need(capture is not None and capture["route"] == route, "incomplete device capture")
    receipt = {"route": route, "stock": descriptor(folder / "stock-before.json"),
               "restoration": descriptor(folder / "restoration.json"), "capture": capture}
    inventory = folder/"rpm-file-inventory.json"
    if inventory.is_file():
        receipt["rpm_inventory"] = descriptor(inventory)
    if getattr(transport, "license_cleanup", None) is not None:
        receipt["license_cleanup"] = {phase: descriptor(folder / (phase + "-licenses.json"))
                                      for phase in ("instrumented", "stock")}
        receipt["hook_restoration"] = {phase: descriptor(folder / (phase + "-hooks.json"))
                                       for phase in ("instrumented", "stock")}
        receipt["profile_readiness"] = {name: descriptor(folder / (name + ".json"))
                                        for name in ("profile-labels", "profile-filenames", "instrumented-startup-smack",
                                                     "instrumented-trained-smack")}
    journal = getattr(getattr(transport, "sdb", None), "retry_log", None)
    if journal is not None:
        path = folder / "sdb-retries.jsonl"
        path.write_bytes(journal.read_bytes())
        receipt["sdb_retries"] = descriptor(path)
    for name in ("root-windows.jsonl", "pretraining-profiles.json", "raw-profiles.json", "stock-restored-smack.json"):
        if (folder/name).is_file():
            receipt[name] = descriptor(folder/name)
    write(folder / "receipt.json", receipt)
    return receipt


def capture_snapshot(path, expected_sha256=None):
    path = Path(path).resolve(strict=True)
    data = path.read_bytes()
    checksum = sha256(data).hexdigest()
    need(expected_sha256 is None or checksum == expected_sha256, "device capture SHA256 differs")
    return {"path": str(path), "sha256": checksum}, parse_json(data)


def read_device_capture(site, mode):
    return capture_snapshot(site["device_capture_receipts"][mode])


def check_capture_ref(collected, checksum):
    ref = collected["device_capture"]
    need(ref["sha256"] == checksum
         and all(collected[scene].get("device_capture") == ref for scene in ("TRAIN", "HELD_OUT")),
         "candidate capture differs from the collection scenes or deployment")
    return ref


def check_capture_restoration_boot(boot, restored):
    need(isinstance(boot, str) and boot and boot == restored["boot_id"],
         "candidate deployment boot differs from capture stock restoration")


def check_captured_scenes(receipt, route, before, after, *, complete=True):
    check_device_restoration(before, after)
    capture = receipt["capture"]
    boot = capture["boot_id"]
    need(receipt["route"] == capture["route"] == route
         and boot not in (before["boot_id"], after["boot_id"]), "device capture is not from the training boot or route")
    if complete:
        need(set(capture["scenes"]) == {"TRAIN", "HELD_OUT"} and all(
            rows and all(row["boot_id"] == boot and row["normal_exit"] is True for row in rows)
            for rows in capture["scenes"].values()), "training workload has missing or foreign process receipts")
    return capture


def device_scene(profile, site, build, out, scene, mode, golden, *, device_capture=None):
    """Normalize one scene from the shared receipt snapshot."""
    ref, receipt = read_device_capture(site, mode) if device_capture is None else device_capture
    root = Path(ref["path"]).parent
    need(receipt["route"] == mode, "wrong device training route")
    before, after = (read(artifact(root, receipt[key])) for key in ("stock", "restoration"))
    captures = check_captured_scenes(receipt, mode, before, after, complete=device_capture is not None)
    manifest = {"scene": scene, "runs": [], "raw": {}, "stdout_sha256": golden,
                "device_capture": ref.copy()}
    need(golden and digest(sorted(captures["launch_app_ids"])) == golden,
         "device application oracle differs from stock")
    from device_sdb import PRIVILEGE_CHECKER_SIDE_EFFECT
    from privilege_boot import BOOT_RACE, admitted
    policy = captures.get("failed_unit_policy")
    if policy == BOOT_RACE:
        proof = captures["privilege_checker"]
        need(proof["boot_id"] == captures["boot_id"] and admitted(proof) == policy == proof["status"],
             "capture boot privilege proof differs")
    if policy in (PRIVILEGE_CHECKER_SIDE_EFFECT, BOOT_RACE):
        apps = captures["launch_app_ids"]
        launched = [row for row in captures["scenes"].get(scene, []) if row["app_id"] in apps]
        need((policy == BOOT_RACE or not after["failed_units"]) and sorted(row["app_id"] for row in launched)
             == sorted(apps * (2 if scene == "TRAIN" else 1)), "incomplete rendering proof for privilege checker exception")
        for row in launched:
            log = artifact(root, row["frame_log"]).read_text().splitlines()
            frame = row["first_swap"]
            need(frame in log and "/DALI " in frame and "eglSwapBuffers finished." in frame,
                 "missing DALI first swap proof")
    declared = captures["providers"]
    stock_targets = set(site.get("device_temporal_stock_targets", ())) if mode == "temporal" else set()
    need(stock_targets <= declared.keys(), "Temporal stock fallback contains an unknown provider")
    if stock_targets:
        manifest["temporal_stock_targets"] = sorted(stock_targets & build["links"].keys())
    ids = {link["deployment"]["packaged_build_id"]: name for name, link in declared.items()}
    need(len(ids) == len(declared) and all(ids), "duplicate or missing device Build ID")
    for name, link in build["links"].items():
        need(name in declared and link["packaged_elf"] == declared[name]["packaged_elf"],
             "device capture was produced by a different training ELF")
    seen = set()
    for row in captures["scenes"].get(scene, []):
        pid, ticks = row["pid"], row["start_ticks"]
        need(type(pid) is int and type(ticks) is int and pid > 0 and ticks > 0 and pid not in seen,
             "duplicate or incomplete device process identity")
        seen.add(pid)
        need(row["normal_exit"] is True and row["boot_id"] == captures["boot_id"],
             "device process has no independent exit evidence")
        need(row["app_id"] in captures["workload_app_ids"], "unexpected device workload process")
        maps = artifact(root, row["maps"])
        observed = row["providers"]
        need(len(observed) == len(set(observed)) and set(observed) <= declared.keys(),
             "unbound device process mappings")
        links = {n: declared[n] for n in observed}
        for link in links.values():
            artifact(root, link["packaged_elf"])
        provider_raw = {}
        if mode == "entry" and row.get("entry"):
            raw = artifact(root, row["entry"])
            provider_raw = entry_partition(raw, out / ("device-entry-" + str(pid)),
                                           pid, links, profile["architecture"])
        elif mode == "temporal":
            for bid, ref in row.get("temporal", {}).items():
                name = ids[bid]
                need(name in observed, "Temporal data for an unmapped device ELF")
                path = artifact(root, ref)
                if name in stock_targets:
                    continue
                weight, trace = observe_profile(Path(os.environ["ORDERFILE_PROFDATA"]), path, bid)
                need(weight == 1 and trace, "missing independent device Temporal trace")
                provider_raw[name] = descriptor(path)
        for name, ref in provider_raw.items():
            if name not in build["links"]:
                continue
            link = build["links"][name]
            records = manifest["raw"].setdefault(name, [])
            records.append({"pid": pid, "start_ticks": ticks, "provider": name, "scene": scene.lower(),
                            "repeat": len(records) + 1, "build_id": link["deployment"]["packaged_build_id"],
                            "elf_sha256": link["packaged_elf"]["sha256"], "timed_raw": ref,
                            "oracle_sha256": golden, "loader": descriptor(maps)})
        manifest["runs"].append({"processes": {pid: ticks}, "observed": sorted(set(observed) & build["links"].keys())})
    manifest["coverage"] = {name: len(manifest["raw"].get(name, [])) for name in build["links"]}
    return manifest


def runtime_args(site, profile, build, out, mode, variables):
    root, payload, worker = [Path(p) for p in (site["installed_root"], build["payload"], build["worker"])]
    args = ["--unshare-user", "--unshare-uts", "--unshare-ipc", "--unshare-net", "--die-with-parent",
            *union_args(root, payload, {"proc", "dev", "sys", "tmp", "run", "of-output", "of-runtime", "of-assets"}),
            "--proc", "/proc", "--proc", "/of-proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run",
            "--dir", "/of-runtime", "--dir", "/of-assets", "--bind", str(out), "/of-output"]
    for label, item in build.get("workload_tools", {}).items():
        args.extend(["--ro-bind", str(artifact(out, item)), "/of-tools/" + label])
    if site.get("workload_root"):
        args.extend(["--ro-bind", site["workload_root"], "/usr/share/orderfile-workloads"])
    args += ["--ro-bind", str(guest_file(worker, str(GUEST / "observer.so"))), "/of-runtime/observer.so"]
    settings = {"LD_LIBRARY_PATH": "/of-runtime:/of-tools:/" + site["libdir"], "LD_DEBUG": "libs",
                "LD_PRELOAD": "/of-runtime/observer.so", "ORDERFILE_OBSERVE": "1",
                "HOME": "/tmp", "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    settings.update(variables)
    if settings.get("GST_REGISTRY_FORK") == "no":
        # /of-output is backed by a newly created directory for this scene and repetition.
        registry = out/"gst-registry.bin"
        need(not registry.exists() and not registry.is_symlink(), "GStreamer registry already exists")
        settings["GST_REGISTRY"] = "/of-output/" + registry.name
    if mode == "entry":
        args += ["--ro-bind", str(guest_file(worker, str(GUEST / "liborderfile-entry.so"))),
                 "/of-runtime/liborderfile-entry.so"]
        settings["ORDERFILE_ENTRY_PROCESS_PATH"] = "/of-output/%p.entry"
    if mode == "temporal":
        settings["LLVM_PROFILE_FILE"] = "/of-output/%b-%p.profraw"
    if profile["collection"] == "qemu-user":
        args += ["--ro-bind", os.environ["ORDERFILE_QEMU"], "/of-runtime/qemu", "--chdir", "/tmp"]
        command = ["/of-runtime/qemu", *(["-cpu", site["qemu_cpu"]] if site.get("qemu_cpu") else [])]
        for k, v in settings.items():
            command += ["-E", k + "=" + v]
    else:
        need(profile["collection"] == "host-native", "unsupported collection environment")
        command = []
        for k, v in settings.items():
            args += ["--setenv", k, v]
    return args, command


def process_ids(folder, mode):
    started = {int(p.stem) for p in folder.glob("*.start")}
    forked = {int(p.stem) for p in folder.glob("*.fork")}
    need(not forked or mode == "oracle", "instrumented fork prefix lacks independent flush evidence")
    need(forked <= started, "child process did not start an independently observed executable")
    need(started and started == {int(p.stem) for p in folder.glob("*.end")}, "incomplete process exit inventory")
    result = {}
    for pid in started:
        ticks = []
        for suffix in ("start", "end"):
            line = (folder / f"{pid}.{suffix}").read_text()
            need(line.split(" ", 1)[0] == str(pid), "PID stamp differs")
            ticks.append(int(line.rsplit(")", 1)[1].split()[19]))
        need(ticks[0] == ticks[1] and ticks[0] > 0, "process start identity differs")
        result[pid] = ticks[0]
    return result


def entry_partition(path, folder, pid, providers, arch):
    lines = path.read_text().splitlines()
    header = lines[0].split()
    need(header == ["ENTRY_PROCESSv1", str(pid), str(len(lines)-2), "0"] and lines[-1] == "END 0",
         "incomplete process Entry stream")
    events, biases = [], {}
    for line in lines[1:-1]:
        ordinal, pc, bias, bid = line.split()
        value = int(bias, 16)
        need(biases.setdefault(bid, value) == value and value > 0 and value % 4096 == 0,
             "multiple mappings or invalid load bias")
        events.append({"ordinal": int(ordinal), "pc": int(pc, 16), "phase": 0, "build_id": bid})
    loads = []
    for name, link in providers.items():
        bid = link["deployment"]["packaged_build_id"]
        if bid not in biases:
            continue
        elf = ELF(Path(link["packaged_elf"]["path"]))
        try:
            loads.append(Load(name, bid, biases[bid], tuple(elf.exec_segments), arch))
        finally:
            elf.data.close()
    need(set(biases) == {load.build_id for load in loads}, "event outside observed provider inventory")
    if not loads:
        return {}
    return split_entry_files(folder, pid, {"pid": pid, "events": events, "phase": 0, "dropped": 0}, loads, False)


def run_scene(profile, site, build, out, scene, mode, golden=None, *, device_capture=None):
    if profile["collection"] == "device-sdb":
        need(mode in ("entry", "temporal"), "device oracles must bind the stock and training receipts")
        return device_scene(profile, site, build, out, scene, mode, golden, device_capture=device_capture)
    workload = profile["workloads"][scene]
    manifest = {"scene": scene, "runs": [], "raw": {}}
    payload = Path(build["payload"])
    ids = [link["deployment"]["packaged_build_id"] for link in build["links"].values()]
    need(all(ids) and len(ids) == len(set(ids)), "duplicate or missing runtime Build ID")
    for repeat in range(1, workload["repetitions"]+1):
        folder = out / (scene + "-" + str(repeat))
        folder.mkdir()
        args, command = runtime_args(site, profile, build, folder, mode, {v["name"]: v["value"] for v in workload.get("environment", [])})
        for item in workload["inputs"]:
            path = artifact(Path(site["assets"]), item)
            args += ["--ro-bind", str(path), "/of-assets/" + item["path"]]
        argv = [a.replace("{assets}", "/of-assets") for a in workload["argv"]]
        need(Path(argv[0]).is_absolute(), "workload executable must be absolute in the private root")
        with (folder / "stdout").open("xb") as stdout, (folder / "loader").open("xb") as stderr:
            sandbox(args, [*command, *argv], env=environment(), stdout=stdout, stderr=stderr,
                           check=True, timeout=site.get("workload_timeout", 120))
        digest = sha(folder / "stdout")
        expected = workload["stdout_sha256"]
        need((expected == "baseline" or digest == expected) and (not golden or digest == golden),
             "workload oracle differs")
        if not golden:
            golden = digest
        logs = (folder / "loader").read_text(errors="replace").splitlines()
        observed = set()
        processes = process_ids(folder, mode)
        expected_raw = set()
        for pid, ticks in processes.items():
            libs = {}
            for line in logs:
                hit = re.match(rf"^\s*{pid}:\s*calling init:\s+(/.+?)\s*$", line)
                if not hit:
                    continue
                guest = hit[1]
                if guest.startswith(("/of-runtime/", "/of-tools/")):
                    continue
                path = guest_file(payload, guest)
                if not path.is_file():
                    path = guest_file(Path(site["installed_root"]), guest)
                need(path.is_file(), "loader reported unknown module: " + guest)
                name = soname(path)
                if name in build["links"]:
                    link = build["links"][name]
                    need(name not in libs and sha(path) == link["packaged_elf"]["sha256"],
                         "duplicate instance or incorrect loaded ELF for " + name)
                    libs[name] = link
            observed.update(libs)
            if mode == "entry":
                raw = folder / f"{pid}.entry"
                if libs or raw.exists():
                    expected_raw.add(raw)
                    paths = entry_partition(raw, folder / f"partition-{pid}", pid, libs, profile["architecture"])
                else:
                    paths = {}
            else:
                paths = {}
                if mode == "temporal":
                    for name, link in libs.items():
                        bid = link["deployment"]["packaged_build_id"]
                        raw = folder / f"{bid}-{pid}.profraw"
                        weight, trace = observe_profile(Path(os.environ["ORDERFILE_PROFDATA"]), raw, bid)
                        need(weight == 1 and trace, "missing independent Temporal trace")
                        paths[name] = descriptor(raw)
                        expected_raw.add(raw)
            for name, desc in paths.items():
                link = libs[name]
                manifest["raw"].setdefault(name, []).append({
                    "pid": pid, "start_ticks": ticks, "provider": name, "scene": scene.lower(),
                    "repeat": len(manifest["raw"].get(name, []))+1,
                    "build_id": link["deployment"]["packaged_build_id"], "elf_sha256": link["packaged_elf"]["sha256"],
                    "timed_raw": desc, "oracle_sha256": digest, "loader": descriptor(folder / "loader")})
        if mode in ("entry", "temporal"):
            pattern = "*.entry" if mode == "entry" else "*.profraw"
            need(expected_raw == set(folder.glob(pattern)), "unexpected or missing per-process profile")
        manifest["runs"].append({"stdout": descriptor(folder / "stdout"), "loader": descriptor(folder / "loader"),
                                 "processes": processes, "observed": sorted(observed)})
    manifest["stdout_sha256"] = golden
    return manifest
