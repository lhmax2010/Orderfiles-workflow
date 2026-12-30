from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "workflow/v1"), str(ROOT / "workflow/generic")]
from provenance import read
from resources import preflight_resources


class ResourceWait(unittest.TestCase):
    def test_consecutive_under_locks_and_disk_stop(self):
        good = {"available_gib": 50, "memory_kib": 10 * 1024**2, "io_full_avg60": 20}
        with TemporaryDirectory() as tmp:
            path = Path(tmp)
            locks = [path / name for name in ("heavy", "gbs")]
            for lock in locks:
                lock.touch()
            site = {"locks": locks}
            with patch("resources.available", side_effect=[good, dict(good, io_full_avg60=21),
                                                          dict(good, memory_kib=1), good, good]), \
                 patch("resources.time.sleep") as sleep:
                receipt = preflight_resources(site, path)
                self.assertEqual([s["consecutive"] for s in receipt["samples"]], [1, 0, 0, 1, 2])
                self.assertEqual([call.args for call in sleep.call_args_list], [(300,)] * 4)
            with patch("resources.available", return_value=dict(good, available_gib=49)), \
                 patch("resources.time.sleep") as sleep, self.assertRaisesRegex(ValueError, "disk"):
                preflight_resources(site, path)
            sleep.assert_not_called()
            self.assertEqual(read(path / "resource-wait.json")["status"], "NO-GO")
