"""Parse timestamped device events and executable PSS, and compute exact rank tests."""

import csv
from datetime import datetime
from math import comb
from pathlib import Path
import re

LOG = r"^(\d\d-\d\d \d\d:\d\d:\d\d\.\d+[-+]\d{4})\s+\w/{tag}\s+\(P\s*(\d+),"
DEFAULT_TAG = "DALI"
DEFAULT_FRAME = "eglSwapBuffers finished."
SYSTEM_END = "OF_SYSTEM_END"


def launch_anchor(text):
    pid = re.search(r"successfully launched pid = (\d+)", text)
    clock = re.search(r"OF_START=(\d{19}) (\d{4})", text)
    if not pid or not clock:
        raise ValueError("launch receipt lacks process or clock anchor")
    return int(pid[1]), int(clock[1]), int(clock[2])


def first_swap(log, pid, year, start, *, tag=DEFAULT_TAG, message=DEFAULT_FRAME):
    pattern = re.compile(LOG.replace("{tag}", re.escape(tag)))
    for line in log.splitlines():
        match = pattern.match(line)
        if match and int(match[2]) == pid and message in line:
            moment = datetime.strptime(f"{year}-{match[1]}", "%Y-%m-%d %H:%M:%S.%f%z")
            end = round(moment.timestamp() * 1000) * 1_000_000
            if end >= start:
                return end
    return None


def application_pss(smaps, targets):
    values, seen, path = dict.fromkeys(targets, 0), set(), None
    for line in smaps.splitlines():
        if re.match(r"^[0-9a-f]+-[0-9a-f]+\s", line):
            parts = line.split(None, 5)
            path = parts[5] if len(parts) == 6 and parts[1].startswith("r-x") else None
        if path in values and (match := re.fullmatch(r"Pss:\s+(\d+) kB", line)):
            values[path] += int(match[1])
            seen.add(path)
    if not seen:
        raise ValueError("application snapshot contains no target executable mapping")
    return values


def system_pss_by_pid(smaps, targets):
    values, processes, current = dict.fromkeys(targets, 0), {}, None
    for line in smaps.splitlines():
        label, amount = line.rsplit(None, 1)
        if label == "PID":
            current = int(amount)
            if current in processes:
                raise ValueError("system snapshot repeats a PID")
            processes[current] = {}
        elif label in values and current is not None:
            pss = int(amount)
            if pss < 0:
                raise ValueError("negative executable PSS")
            values[label] += pss
            owned = processes[current]
            owned[label] = owned.get(label, 0) + pss
        else:
            raise ValueError("invalid system snapshot record")
    return values, processes


def system_pss(smaps, targets, pid):
    values, processes = system_pss_by_pid(smaps, targets)
    if pid not in processes:
        raise ValueError("system snapshot missed sampled application")
    return values, dict.fromkeys(targets, 0) | processes[pid]


def parse_snapshot(sample, targets, pid, swap, *, archived=False):
    stamp, _, raw = sample.partition("\n")
    app_raw, delimiter, system_raw = raw.partition("\nSYSTEM\n")
    if not delimiter or not stamp.isdecimal():
        raise ValueError("incomplete PSS snapshot")
    if not archived:
        system_raw, marker, tail = system_raw.rpartition("\n" + SYSTEM_END)
        if not marker or tail.strip() or SYSTEM_END in system_raw:
            raise ValueError("truncated SYSTEM snapshot")
    application = application_pss(app_raw, targets)
    system, own = system_pss(system_raw, targets, pid)
    if sum(own.values()) <= 0 or any(system[path] < own[path] for path in targets):
        raise ValueError("system executable PSS is incomplete")
    return (int(stamp) - swap) / 1e6, application, system, own


def mann_whitney(left, right):
    """Exact two-sided permutation using averaged ranks for ties."""
    n, m = len(left), len(right)
    if not n or not m:
        raise ValueError("empty Mann–Whitney comparison")
    values = sorted([(x, True) for x in left] + [(x, False) for x in right])
    ranks, observed, i = [], 0, 0
    while i < len(values):
        j = i + 1
        while j < len(values) and values[j][0] == values[i][0]:
            j += 1
        rank = i + j + 1
        ranks.extend([rank] * (j - i))
        observed += rank * sum(is_left for _, is_left in values[i:j])
        i = j
    counts = [{0: 1}] + [{} for _ in range(n)]
    for i, rank in enumerate(ranks, 1):
        for count in range(min(i, n), 0, -1):
            for score, amount in counts[count - 1].items():
                new = score + rank
                counts[count][new] = counts[count].get(new, 0) + amount
    center = n * (n + m + 1)
    extreme = sum(amount for score, amount in counts[n].items() if abs(score - center) >= abs(observed - center))
    return (observed - n * (n + 1)) / 2, extreme / comb(n + m, n)


def tsv(path, fields, rows):
    with path.open("w", newline="") as stream:
        table = csv.writer(stream, delimiter="\t", lineterminator="\n")
        table.writerow(fields.split())
        table.writerows(rows)
