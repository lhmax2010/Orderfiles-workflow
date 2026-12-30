"""Prove a build-window-only c_mtime delta across complete RPM newc payloads."""
from contextlib import ExitStack
from datetime import datetime, timezone
import re
import subprocess

from provenance import need


def build_window(log, spec):
    # Use the UTC clock of the worker that wrote the payload, independent of host timezone.
    pattern = (r'^\[\s*\d+s\] \S+ (started|finished) "build ' + re.escape(spec)
               + r'" at ([A-Za-z]{3} [A-Za-z]{3} +\d{1,2} \d{2}:\d{2}:\d{2} UTC \d{4})\.$')
    records = re.findall(pattern, log.read_text(errors="replace"), re.M)
    need([r[0] for r in records] == ["started", "finished"], "GBS_BUILD_WINDOW_UNPROVEN")
    bounds = [int(datetime.strptime(value, "%a %b %d %H:%M:%S UTC %Y").replace(tzinfo=timezone.utc).timestamp())
              for _, value in records]
    need(bounds[0] <= bounds[1], "GBS_BUILD_WINDOW_REVERSED")
    return bounds


def compare_newc(left, right, windows):
    count = 0
    while True:
        a, b = left.read(110), right.read(110)
        if (len(a) != 110 or len(b) != 110 or a[:6] not in (b"070701", b"070702")
                or a[:46] != b[:46] or a[54:] != b[54:]):
            return None
        name_length = int(a[94:102], 16)
        size = int(a[54:62], 16)
        name = left.read(name_length)
        if len(name) != name_length or not name.endswith(b"\0") or name != right.read(name_length):
            return None
        if a[46:54] != b[46:54]:
            need(windows is not None and len(windows) == 2, "GBS_BUILD_WINDOW_UNPROVEN")
            if (not all(re.fullmatch(b"[0-9A-Fa-f]{8}", h[46:54]) for h in (a,b))
                    or int(a[46:54], 16) == int(b[46:54], 16)):
                return None
            for header, (start, end) in zip((a, b), windows):
                need(start <= int(header[46:54], 16) <= end, "RPM_CPIO_MTIME_OUTSIDE_BUILD_WINDOW")
            count += 1
        remaining = (-(110 + name_length)) % 4 + size + (-size) % 4
        while remaining:
            chunk = left.read(min(1 << 20, remaining))
            if not chunk or chunk != right.read(len(chunk)):
                return None
            remaining -= len(chunk)
        if name == b"TRAILER!!!\0":
            return count if left.read() == right.read() else None


def timestamp_difference(original, observed, windows):
    with ExitStack() as stack:
        processes = [stack.enter_context(subprocess.Popen(["rpm2cpio", rpm], stdout=subprocess.PIPE))
                     for rpm in (original, observed)]
        count = compare_newc(processes[0].stdout, processes[1].stdout, windows)
        if count is not None:
            need(all(p.wait() == 0 for p in processes), "cannot compare RPM payloads")
        return count
