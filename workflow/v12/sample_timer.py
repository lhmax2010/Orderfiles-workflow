"""Stage the device timer and decode one complete first-frame and PSS reply."""

from dataclasses import dataclass
from pathlib import Path
import re
import shlex

from metrics import DEFAULT_FRAME, DEFAULT_TAG, first_swap
from trial_budget import SampleWindowMiss, in_sample_window
from provenance import need, sha, write
from display import require_no_oom

TEMPLATE = Path(__file__).with_name("sample_trial.sh")
DONE = "OF_M2_END"
LOG_SECTION = "OF_M2_DLOG"
TIMEOUT_SECONDS = 25
SAMPLE_DELAY_NS = 5_000_000_000


@dataclass(frozen=True)
class Timer:
    path: str
    digest: str
    tag: str = DEFAULT_TAG
    message: str = DEFAULT_FRAME


def render(scope, *, tag=DEFAULT_TAG, message=DEFAULT_FRAME):
    template = TEMPLATE.read_text()
    need(template.count("@SYSTEM_PSS@") == 1, "device timer lacks a unique PSS command")
    need(re.fullmatch(r"[A-Za-z0-9_]+", tag) and re.fullmatch(r"[ -~]+", message)
         and "\\" not in message, "invalid dlog frame signal")
    return (template.replace("@SYSTEM_PSS@", scope)
            .replace("@LOG_TAG@", shlex.quote(tag)).replace("@LOG_MESSAGE@", shlex.quote(message))
            .replace("@TIMEOUT_NS@", str(TIMEOUT_SECONDS * 1_000_000_000))
            .replace("@SAMPLE_DELAY_NS@", str(SAMPLE_DELAY_NS)))


def stage_timer(session, folder, scope, *, tag=DEFAULT_TAG, message=DEFAULT_FRAME):
    source = folder/"sample-trial.sh"
    source.write_text(render(scope, tag=tag, message=message))
    target = session.base + "/sample-trial.sh"
    digest = sha(source)
    with session.sdb.elevated():
        session.sdb.put(source, target)
        need(session.sdb.file_hash(target) == digest, "staged device timer differs")
    write(folder/"device-timer.json", {"sha256": digest, "source": source.name})
    return Timer(target, digest, tag, message)


def timer_command(timer, pid, start, year, *, sample):
    target, digest = timer.path, timer.digest
    need(re.fullmatch(r"[a-f0-9]{64}", digest) is not None, "invalid device timer SHA256")
    mode = "sample" if sample else "frame"
    check = shlex.quote(f"{digest}  {target}")
    return (f"printf '%s\\n' {check} | sha256sum --check --status && "
            f"/bin/sh -e {shlex.join((target, str(pid), str(start), str(year), mode))}")


def run_timer(sdb, timer, pid, start, year, *, sample):
    # Run the SHA check and the timing loop in a single device shell invocation.
    return sdb.read(timer_command(timer, pid, start, year, sample=sample), timeout=60)


def parse_reply(reply, pid, start, year, *, sample, tag=DEFAULT_TAG, message=DEFAULT_FRAME):
    text = reply.rstrip("\n")
    header, _, body = text.partition("\n")
    payload, delimiter, dlog = ("\n" + body).partition(f"\n{LOG_SECTION}\n")
    need(delimiter and dlog.endswith("\n" + DONE) and dlog.count("\n" + DONE) == 1
         and "\n" + LOG_SECTION + "\n" not in dlog, "incomplete device timer receipt")
    raw = dlog.removesuffix("\n" + DONE)
    match = re.fullmatch(r"OF_M2_RESULT=(SAMPLE|FRAME|TIMEOUT|OOM)(?: (\d+))?", header)
    need(match is not None, "invalid device timer result")
    result, stamp = match.groups()
    require_no_oom(raw, pid)
    if result == "TIMEOUT":
        need(stamp is None and not payload, "invalid device timer timeout")
        return None, None, raw
    need(result == ("SAMPLE" if sample else "FRAME") and stamp is not None and bool(payload) == sample,
         "device timer result differs from the requested capture")
    swap = int(stamp)
    need(swap == first_swap(raw, pid, year, start, tag=tag, message=message)
         and swap <= start + TIMEOUT_SECONDS * 1_000_000_000,
         "device and host first-frame timestamps disagree")
    return swap, payload.removeprefix("\n") if sample else None, raw


def capture(sdb, timer, pid, start, year, *, sample=True):
    raw = run_timer(sdb, timer, pid, start, year, sample=sample)
    return parse_reply(raw, pid, start, year, sample=sample, tag=timer.tag, message=timer.message)


def check_sample_window(folder, pid, observed_pids, delay):
    need(observed_pids == [pid], "PSS snapshot application PID changed")
    if not in_sample_window(delay):
        raise SampleWindowMiss(pid, folder, delay)
