"""Apply the declared refill budget to measurement timing misses."""

from collections import Counter
from math import isfinite
from provenance import need


IN_BOOT_MISS_LIMIT = 4


def in_sample_window(delay):
    return 4900 <= delay <= 5500


def check_miss_reason(reason, delay):
    need((reason == "FIRST_FRAME_TIMEOUT" and delay is None)
         or (reason == "PSS_WINDOW" and type(delay) in (int, float) and isfinite(delay)
             and delay >= 0 and not in_sample_window(delay)), "unapproved measurement miss reason or delay")


class TrialMiss(ValueError):
    def __init__(self, pid, folder, reason, message):
        super().__init__(message)
        self.pid = pid
        self.folder = folder
        self.reason = reason
        self.delay_ms = None


class FirstFrameMiss(TrialMiss):
    def __init__(self, pid, folder):
        super().__init__(pid, folder, "FIRST_FRAME_TIMEOUT", "missing first DALi eglSwapBuffers signal within 25 seconds")


class SampleWindowMiss(TrialMiss):
    def __init__(self, pid, folder, delay_ms):
        super().__init__(pid, folder, "PSS_WINDOW", f"PSS snapshot at {delay_ms:.1f} ms after the first frame")
        self.delay_ms = delay_ms


class MissLimit(ValueError):
    pass


class MissBudget:
    per_arm = 2
    total = 3

    def __init__(self, *, total=3):
        self.total = total
        self.counts = Counter()
        self.total_missed = 0

    def record(self, arm, retry, reason, delay):
        check_miss_reason(reason, delay)
        self.counts[arm] += 1
        self.total_missed += 1
        if retry:
            raise MissLimit("repeat missed the measurement at the same trial index")
        if self.counts[arm] > self.per_arm or self.total_missed > self.total:
            raise MissLimit("predeclared measurement miss budget exceeded")

    def measure(self, arm, attempt, record_and_exit):
        for retry in (False, True):
            try:
                return attempt(retry)
            except TrialMiss as error:
                record_and_exit(error, retry)
                try:
                    self.record(arm, retry, error.reason, error.delay_ms)
                except MissLimit as limit:
                    raise limit from error
