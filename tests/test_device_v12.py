"""v1.2 offline coverage. No SDB process or device connection is required."""

from copy import deepcopy
import tarfile
from datetime import datetime
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"workflow"/name) for name in ("v12", "v1", "generic")]
from boot_gate import BootRetryBudget, RETRY_CHECKS, capture_units
from device_hooks import CACHE, POLICY, SHADER, archive_receipt
from device_sdb import DeviceBootGateError, DeviceIdentityError, DeviceTargetError, Sdb, pager_safe
from display import audit_display, cma_state, display_gate, display_state
from helper_rpm import build_helper
from metrics import first_swap, parse_snapshot
from physical import ABBA, HeadedCollection, admitted_measurement, restart_service, run_abba, run_in_boot, summarize_boots
from provenance import descriptor, read, sha, write
from remount import classify_remounts
from sample_timer import Timer, check_sample_window, parse_reply, render, timer_command
from trial_budget import FirstFrameMiss, MissBudget, SampleWindowMiss
from warm_cache import restore_warm_hooks, verify_stock_hooks, verify_warm_hooks, warm_manifest

ELF = "/usr/lib/libproduct.so"
START = int(datetime.fromisoformat("2026-12-19T16:28:24+09:00").timestamp()) * 10**9
SWAP = START + 521_000_000
PORT = "== /sys/class/drm/card1-DP-1 ==\nstatus:\nconnected\nenabled:\nenabled\npreferred:\n1366x768\n"
ACTIVE = ('== /sys/kernel/debug/dri/0/state ==\nconnector[3]: DP-1\n\tcrtc=crtc-0\n'
          'crtc[4]: crtc-0\n\tactive=1\n\tmode: "1366x768": 60 85500 1366 768\n')
FRAME = "12-19 16:28:24.521+0900 I/VIDEO (P10177, T2): FIRST_FRAME"
TARGET = SHADER + "/color.shader"


def mock_measurement(root):
    """Produce device-style receipts from a fake reader with a real hook tar."""
    adapter = Mock()
    archive = root/"stock.tar"
    with tarfile.open(archive, "w") as tar:
        item = tarfile.TarInfo(SHADER.lstrip("/"))
        item.type = tarfile.DIRTYPE
        tar.addfile(item)
    roots = dict.fromkeys((CACHE, POLICY, SHADER))
    roots.update({name: name for name in roots})
    hooks = {"links": {}, "roots": roots, "entries": archive_receipt(archive.read_bytes(), roots, [SHADER])}

    def snapshot(path, boot):
        proof = {"status": "BASELINE", "boot_id": boot, "failed_units": []}
        value = {"serial": "fixture-board", "image": "fixture-image", "boot_id": boot, "uid": 5001,
                 "root_mount": "ro", "root_mount_line": "/dev/test / ext4 ro 0 0",
                 "hooks": hooks, "apps": {"resident": [500]}, "elf": {ELF: ["a"*64, {}]},
                 "packages": {"fixture": "fixture-1.armv7l"}, "rpm_verify": {"fixture": {"rc": 0, "output": []}},
                 "privilege_checker": proof, "failed_unit_policy": "BASELINE", "failed_units": []}
        write(path, value)
        return descriptor(path)

    adapter.admit.side_effect = lambda path: snapshot(path/"before.json", "stock-before")
    adapter.restore.side_effect = lambda path: snapshot(path/"after.json", "stock-after")
    observed = root/"warm-hooks.json"
    write(observed, hooks)
    adapter.prepare.return_value = {"warm_hooks": descriptor(observed), "cache_hook": SHADER, "manifest": {},
                                    "stock_archive": descriptor(archive), "warm_archive": descriptor(archive)}

    def verify(boot, folder):
        path = folder/"observed-hooks.json"
        write(path, {"boot_id": boot, "hooks": hooks})
        return descriptor(path)

    adapter.verify.side_effect = verify
    def display(boot, folder):
        path = folder/"display.json"
        current = display_state(PORT.replace("1366x768", "1920x1080"), ACTIVE.replace("1366", "1920").replace("768", "1080"))
        write(path, {"boot_id": boot, **current})
        return descriptor(path)
    adapter.display.side_effect = display
    return adapter


def service_restart_fixture(board, unit, comm, boot):
    return {"unit": unit, "boot_id": boot, "before": {"pid": 10, "start_ticks": 100},
            "after": {"pid": 11, "start_ticks": 101}}


def mock_in_boot(root, *, repeated=False):
    adapter = mock_measurement(root)
    adapter.rpm_file_inventory.return_value = {"fixture": {
        key: ["/usr/lib/fixture.so\t-rwxr-xr-x\t"] for key in ("stock", "replacement", "installed")}}
    adapter.unit, adapter.comm = "example.service", "example"
    installed = {}
    plans = {}
    previous = "stock-before"
    for arm in ("A", "G"):
        path = root/(arm + "-plan.json")
        write(path, {"arm": arm, "cold_service": adapter.unit,
                     "rpm_sha256": {"fixture": "a"*64}, "elf": {ELF: ["a"*64, {}]}})
        plans[arm] = descriptor(path)
    adapter.arm_plan.side_effect = plans.__getitem__

    def install(arm, folder):
        path = folder/"install.json"
        write(path, {**read(Path(plans[arm]["path"])), "plan": plans[arm], "serial": "fixture-board",
                     "image": "fixture-image", "before_boot_id": previous})
        installed[arm] = descriptor(path)
        return installed[arm]

    def boot(arm, folder, again):
        nonlocal previous
        previous = "arm-A" if repeated else "arm-" + arm
        path = folder/"boot.json"
        write(path, {**read(Path(installed[arm]["path"])), "boot_id": previous, "uid": 5001,
                     "installation": installed[arm]})
        return descriptor(path)

    adapter.install.side_effect = install
    adapter.boot.side_effect = boot

    def sample(boot, cache, slot, folder, again):
        result = trial(boot, slot + (100 if cache == "hot" else 0))
        timing = result["timing"]
        pid = timing["pid"] + slot + (100 if cache == "hot" else 0)
        timing.update(pid=pid, observed_pids=[pid])
        return result

    adapter.sample.side_effect = sample
    return adapter


def trial(boot, index, delay_ms=5000):
    frame = START + index*1000000
    return {"boot_id": boot, "system_pss_kib": 9, "app_pss_kib": 8, "latency_ms": index,
            "timing": {"pid": 101, "observed_pids": [101], "start_ns": START,
                       "first_frame_ns": frame, "sample_ns": frame + delay_ms*1000000}}


def locks_for(root):
    paths = [root/"first", root/"second"]
    for path in paths:
        path.touch()
    return paths


TEST_ENDPOINT = f"{IPv4Address(0xc0000201)}:26101"


class DeviceContracts(unittest.TestCase):
    def test_transport_normalizes_crlf_and_rejects_missing_pager_switch(self):
        board = Sdb(TEST_ENDPOINT, "serial", "image")
        def reply(_, command, **kwargs):
            marker = command.split("printf")[-1].split("__OF_")[1].split("__")[0]
            return SimpleNamespace(stdout=f"one\r\ntwo\r\n__OF_{marker}__0\r\n".encode(), returncode=0)
        with patch.object(board, "run", side_effect=reply) as call:
            self.assertEqual(board.shell("systemctl --no-pager status example.service"), "one\ntwo")
            with self.assertRaisesRegex(ValueError, "requires --no-pager"):
                board.shell("journalctl -b")
            self.assertEqual(call.call_count, 1)
        self.assertEqual(pager_safe("systemctl --no-pager status; journalctl --no-pager -b").count("--no-pager"), 2)

    def test_display_resolution_and_cma_are_audited_by_mock_sdb(self):
        display = display_state(PORT, "")
        self.assertEqual(display_gate(display, required_mode="1366x768"), "UNVERIFIED")
        with self.assertRaises(DeviceTargetError):
            display_gate(display_state(PORT + PORT.replace("DP-1", "DP-2"), ""), required_mode="1366x768")
        with self.assertRaises(DeviceTargetError):
            display_gate(display, required_mode="1920x1080")
        self.assertEqual(cma_state("CmaTotal: 40 kB\nCmaFree: 30 kB")["CmaFree"], 30)
        with TemporaryDirectory() as tmp:
            collection = SimpleNamespace(required_mode="1366x768", sdb=Mock(), read_window=Mock(return_value=TemporaryDirectory()))
            collection.sdb.read.side_effect = [PORT, ACTIVE, "CmaTotal: 40 kB\nCmaFree: 30 kB"]
            observed = audit_display(collection, Path(tmp), "boot", "boot-id", None)
            self.assertEqual(observed["port"], "DP-1")
            self.assertEqual(read(Path(tmp)/"boot-display.json")["cma_kib"]["CmaFree"], 30)

    def test_i05_unverified_direct_display_cannot_publish_abba_statistics(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            adapter = mock_measurement(root)
            adapter.boot.return_value = "candidate"
            def preferred(boot, folder):
                path = folder/"display.json"
                mode = "1920x1080"
                write(path, {"boot_id": boot, **display_state(PORT.replace("1366x768", mode), "")})
                return descriptor(path)
            adapter.display.side_effect = preferred
            with self.assertRaisesRegex(ValueError, "UNVERIFIED"):
                run_abba(adapter, root/"results", locks_for(root), settle=0, sleep=Mock())
            self.assertFalse((root/"results/summary.json").exists())
            adapter.sample.assert_not_called()

    def test_remounts_require_boot_or_exact_witness(self):
        early = "[ 1.00] ext4 (root) re-mounted r/o"
        planned = "[ 2.00] ext4 (root) re-mounted r/w"
        other = "[ 3.00] ext4 (other) re-mounted r/w"
        self.assertEqual([x["source"] for x in classify_remounts("\n".join((early, planned, other)), 1_500_000, (planned,))],
                         ["BOOT", "INSTALLATION_WINDOW", "UNATTRIBUTED"])

    def test_failed_boot_retry_requires_named_proofs_and_retries_once(self):
        error = DeviceBootGateError("boot blocked", {"boot_id": "boot", "failed_units": ["test.service"]})
        attempt = Mock(side_effect=[error, "good"])
        proof = {"failed_units": ["test.service"], "diagnostics": "slot", "checks": dict.fromkeys(RETRY_CHECKS, True)}
        save = Mock()
        self.assertEqual(BootRetryBudget(maximum=3).boot("A", attempt, Mock(return_value=proof), save), "good")
        self.assertEqual([call.args for call in attempt.call_args_list], [(False,), (True,)])
        broken = Mock(side_effect=error)
        with self.assertRaises(DeviceBootGateError):
            BootRetryBudget().boot("A", broken, Mock(return_value={**proof, "checks": {}}), Mock())
        broken.assert_called_once_with(False)

    def test_failed_units_use_package_ownership(self):
        unit = "test.service"
        cmd = Mock()
        cmd.read.side_effect = lambda script, **kwargs: (
            "FragmentPath=/usr/lib/systemd/system/test.service\nDropInPaths=\nExecStart={ path=/usr/bin/test-unit ; argv[]=test ; }\nOF_DIAG_RC=0"
            if "systemctl show" in script else
            script.split()[-1] if script.startswith("readlink") else
            "installed-rpm\n\nOF_RPM_RC=0" if "rpm -qf" in script else "capture\nOF_DIAG_RC=0")
        with TemporaryDirectory() as tmp:
            rows = capture_units(cmd, Path(tmp), [unit], {"installed-rpm"}, {})
        self.assertFalse(rows[unit]["outside_group"])

    def test_prewarm_proof_archive_and_stock_cleanup_are_distinct(self):
        stock = {"roots": {SHADER: SHADER}, "links": {}, "entries": {SHADER: {"type": "directory"}}}
        warm = deepcopy(stock)
        warm["entries"][TARGET] = {"type": "file", "sha256": "a" * 64, "uid": 5, "gid": 6, "smack": {"SMACK64": "_"}}
        manifest = warm_manifest(stock, warm)
        self.assertEqual(set(manifest), {TARGET})
        verify_warm_hooks(warm, deepcopy(warm))
        for change in ("new", "sha256", "uid", "smack"):
            altered = deepcopy(warm)
            if change == "new":
                altered["entries"][TARGET + ".extra"] = altered["entries"][TARGET]
            else:
                altered["entries"][TARGET][change] = None
            with self.assertRaisesRegex(ValueError, "prewarmed hooks differ"):
                verify_warm_hooks(warm, altered)
        verify_stock_hooks(stock, deepcopy(stock), manifest)
        with self.assertRaises(ValueError):
            verify_stock_hooks(stock, warm, manifest)
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            source = folder/"archive"
            source.write_bytes(b"warm")
            with patch("warm_cache.restore_hooks", return_value=warm) as restore:
                restore_warm_hooks(Mock(file_hash=Mock(return_value=sha(source))),
                                   {"hooks": warm, "device": "/tmp/warm", "archive": source, "archive_sha256": sha(source)},
                                   folder, "install", "boot")
                self.assertEqual(restore.call_args.args[1:3], ("/tmp/warm", warm))
            self.assertEqual(HeadedCollection.hook_backup_path(None, folder), folder/"stock/hooks.tar")

    def test_helper_rejects_different_recorders_before_build(self):
        with TemporaryDirectory() as tmp:
            output = Path(tmp)
            a, b = output/"one", output/"two"
            a.write_bytes(b"one")
            b.write_bytes(b"two")
            with patch("helper_rpm.subprocess.run") as run, self.assertRaisesRegex(ValueError, "bytes differ"):
                build_helper(output, {"a": descriptor(a), "b": descriptor(b)}, architecture="armv7l", release=1)
            run.assert_not_called()


class Measurements(unittest.TestCase):
    def test_timer_decodes_configured_dlog_and_snapshot(self):
        raw = f"OF_M2_RESULT=SAMPLE {SWAP}\n{SWAP+5_000_000_000}\n000a-000b r-xp 0 00:00 1 {ELF}\n"
        raw += f"Pss: 12 kB\nSYSTEM\nPID 10177\n{ELF} 12\nOF_SYSTEM_END\nOF_M2_DLOG\n{FRAME}\nOF_M2_END"
        swap, sample, dlog = parse_reply(raw, 10177, START, 2026, sample=True, tag="VIDEO", message="FIRST_FRAME")
        self.assertEqual((swap, dlog), (SWAP, FRAME))
        self.assertEqual(parse_snapshot(sample, [ELF], 10177, swap)[0], 5000)
        self.assertEqual(first_swap(FRAME.replace("P10177", "P 1234"), 1234, 2026, START,
                                    tag="VIDEO", message="FIRST_FRAME"), SWAP)
        self.assertNotIn("@LOG_TAG@", render(":", tag="VIDEO", message="FIRST_FRAME"))
        timeout = "OF_M2_RESULT=TIMEOUT\nOF_M2_DLOG\nno frames\nOF_M2_END"
        self.assertEqual(parse_reply(timeout, 10177, START, 2026, sample=True), (None, None, "no frames"))

    def test_timer_pin_mismatch_never_executes(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)/"timer"
            ran = Path(tmp)/"ran"
            path.write_text(f"touch {ran}\n")
            command = timer_command(Timer(str(path), "0"*64), 10177, START, 2026, sample=True)
            result = subprocess.run(["/bin/sh", "-ec", command], check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(ran.exists())

    def test_window_and_frame_misses_share_the_refill_budget(self):
        record = Mock()
        budget = MissBudget(total=4)
        with self.assertRaises(SampleWindowMiss):
            check_sample_window(Path("trial"), 1, [1], 5501)
        timed_out = FirstFrameMiss(1, Path("trial"))
        self.assertEqual(budget.measure("A", Mock(side_effect=[timed_out, "ok"]), record), "ok")
        budget.measure("A", Mock(side_effect=[SampleWindowMiss(1, Path("trial"), 4900-1), "ok"]), record)
        self.assertEqual(budget.total_missed, 2)

    def test_verified_service_restart_changes_pid_and_process_birth(self):
        board = Mock()
        board.identity.return_value = {"boot_id": "b"}
        def stat(pid, birth):
            return f"{pid} (service) S " + "0 " * 18 + str(birth)
        board.read.side_effect = ["ActiveState=active\nSubState=running\nMainPID=10", "10", stat(10,100),
                                  "ActiveState=active\nSubState=running\nMainPID=20", "20", stat(20,200)]
        proof = restart_service(board, "example.service", "example", "b")
        self.assertEqual((proof["before"]["pid"], proof["after"]["pid"]), (10, 20))
        board.shell.assert_called_once_with("systemctl --no-pager restart example.service", timeout=75)

    def test_abba_installs_only_on_transitions_and_uses_boot_units(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            adapter = mock_measurement(root)
            counter = iter(range(1, 11))
            adapter.boot.side_effect = lambda *args: str(next(counter))
            adapter.idle.return_value = 7
            adapter.sample.side_effect = lambda boot, cache, index, folder, again: {
                **trial(boot, index), "system_pss_kib": int(boot),
            }
            output = root/"results"
            stats = run_abba(adapter, output, locks_for(root), settle=0, sleep=Mock())
            actual = read(output/"boots.json")
        self.assertEqual(tuple(row["arm"] for row in actual), ABBA)
        self.assertEqual(adapter.install.call_count, 6)
        self.assertEqual(adapter.sample.call_count, 60)
        adapter.restore.assert_called_once()
        self.assertEqual(stats["groups"]["system_pss_kib"]["G"]["n"], 5)
        self.assertEqual(stats["comparisons"]["app_pss_kib"]["A_late_vs_early"]["n_left"], 3)
        with self.assertRaisesRegex(ValueError, "complete ABBA"):
            summarize_boots(actual[:-1])

    def test_in_boot_only_restarts_service_for_cold_slots(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            adapter = mock_in_boot(root)
            with patch("physical.restart_service", side_effect=service_restart_fixture) as restart:
                rows = run_in_boot(adapter, root/"within-boot", locks_for(root), ["A"], trials=2)
        self.assertEqual(restart.call_count, 2)
        self.assertEqual([bool(row["service_restart"]) for row in rows], [True, True, False, False])
        adapter.restore.assert_called_once()

    def test_in_boot_rejects_arm_plan_that_requires_device_admission(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            adapter = mock_in_boot(root)
            job = None

            def plan(arm):
                return job.out / arm

            adapter.arm_plan.side_effect = plan
            output = root/"within-boot"
            with patch("physical.device_lock") as lock, patch("physical.restart_service") as restart:
                with self.assertRaisesRegex(ValueError, r"A: arm_plan must be available before device admission") as error:
                    run_in_boot(adapter, output, locks_for(root), ("A", "G"), smoke=True)
                lock.assert_not_called()
                restart.assert_not_called()
            self.assertIsInstance(error.exception.__cause__, AttributeError)
            adapter.admit.assert_not_called()
            adapter.install.assert_not_called()
            adapter.restore.assert_not_called()
            self.assertFalse((output/"in-boot-evidence.json").exists())

    def test_device_identity_failure_holds_recovery_without_device_actions(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            adapter = mock_measurement(root)
            with self.assertRaises(DeviceIdentityError):
                with admitted_measurement(adapter, root, locks_for(root)):
                    raise DeviceIdentityError("unexpected device")
            self.assertEqual(read(root/"recovery-held.json")["reason"], "DeviceIdentityError")
        adapter.restore.assert_not_called()

    def test_b06_window_overrun_never_publishes_statistics(self):
        for method in ("abba", "in-boot"):
            with self.subTest(method=method), TemporaryDirectory() as tmp:
                root = Path(tmp)
                output = root/"results"
                adapter = mock_in_boot(root) if method == "in-boot" else mock_measurement(root)
                if method == "abba":
                    adapter.boot.return_value = "one-boot"
                adapter.idle.return_value = 7
                adapter.sample.side_effect = lambda boot, cache, index, folder, again: trial(boot, index, 6000)
                from trial_budget import MissLimit
                with patch("physical.restart_service", side_effect=service_restart_fixture), self.assertRaisesRegex(MissLimit, "same trial"):
                    if method == "abba":
                        run_abba(adapter, output, locks_for(root), settle=0, sleep=Mock())
                    else:
                        run_in_boot(adapter, output, locks_for(root), ["A"], trials=1)
                self.assertEqual([r["delay_ms"] for r in read(output/"missed.json")], [6000, 6000])
                self.assertFalse((output/"summary.json").exists())
                self.assertFalse((output/"trials.json").exists())

    def test_b06_missing_restoration_and_warmup_evidence_stop(self):
        for missing in ("restore", "prepare"):
            with self.subTest(missing=missing), TemporaryDirectory() as tmp:
                root = Path(tmp)
                output = root/"results"
                adapter = mock_measurement(root)
                method = getattr(adapter, missing)
                method.side_effect = None
                method.return_value = None
                adapter.boot.side_effect = map(str, range(1, 11))
                adapter.idle.return_value = 7
                adapter.sample.side_effect = lambda boot, cache, index, folder, again: trial(boot, index)
                with self.assertRaisesRegex(ValueError, "missing"):
                    run_abba(adapter, output, locks_for(root), settle=0, sleep=Mock())
                self.assertFalse((output/"summary.json").exists())


if __name__ == "__main__":
    unittest.main()
