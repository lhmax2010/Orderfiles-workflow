"""Wait for two consecutive five-minute resource samples inside the ordered host locks."""
from contextlib import contextmanager
import time
from pathlib import Path

from gbs_package import available
from gbs_replay import host_locks
from provenance import need, write


@contextmanager
def build_slot(site, path):
    config = site.get("limits", {})
    disk = config.get("disk_gib", 50)
    memory = config.get("memory_gib", 10)
    psi = config.get("io_full_avg60", 20)
    need(disk >= 50 and memory >= 10 and 0 <= psi <= 20, "resource limits weaken admission")
    locks = list(map(Path, site["locks"]))
    need(len(locks) == 2, "two ordered shared locks required")
    start = time.monotonic()
    with host_locks(locks):
        locked = time.monotonic()
        samples = []
        receipt = {"lock_wait_seconds": locked - start, "interval_seconds": 300, "samples": samples}
        streak = 0
        while streak < 2:
            row = available(path)
            elapsed = time.monotonic() - locked
            space = row["available_gib"] >= disk
            enough = space and row["memory_kib"] >= memory * 1024**2 and row["io_full_avg60"] <= psi
            streak = streak + 1 if enough else 0
            samples.append({**row, "elapsed_seconds": elapsed, "consecutive": streak})
            status = "NO-GO" if not space else "PASS" if streak == 2 else "WAITING"
            receipt.update(status=status, sample_wait_seconds=elapsed, total_wait_seconds=elapsed + locked - start)
            write(path / "resource-wait.json", receipt)
            need(space, f"insufficient scratch disk: {row}")
            if streak < 2:
                time.sleep(300)
        yield receipt


def preflight_resources(site, path):
    with build_slot(site, path) as receipt:
        return receipt
