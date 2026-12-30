"""Pin compiler time to the unique date/time embedded in the published target ELFs."""
from datetime import datetime, timezone, timedelta
from pathlib import Path
import re

from provenance import need

DEVIATION = "SOURCE_DATE_EPOCH_PINNED"
STAMP = re.compile(
    rb"(?<![A-Za-z])(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
    rb"[ 0-3][0-9] [0-9]{4} [0-2][0-9]:[0-5][0-9]:[0-5][0-9](?=\x00)"
)
ZONES = {"UTC": timezone.utc, "KST": timezone(timedelta(hours=9))}


def timestamps(path):
    return {value.decode("ascii") for value in STAMP.findall(Path(path).read_bytes())}


def epoch(stamp, zone):
    need(zone in ZONES, "invalid source date epoch timezone")
    return int(datetime.strptime(stamp, "%b %d %Y %H:%M:%S").replace(tzinfo=ZONES[zone]).timestamp())


def stock_clock(paths, zone="UTC"):
    matches = set().union(*(timestamps(path) for path in paths))
    need(len(matches) <= 1, "different stock compilation timestamps: " + ", ".join(sorted(matches)))
    if not matches:
        return None
    stamp = matches.pop()
    return {"status": DEVIATION, "timestamp": stamp, "zone": zone, "epoch": epoch(stamp, zone)}


def compiler_environment(pinned, inherited):
    if pinned is None:
        return None
    value = pinned["epoch"]
    need(pinned["status"] == DEVIATION and type(value) is int and value > 0
         and value == epoch(pinned["timestamp"], pinned["zone"]), "invalid pinned compiler epoch")
    return {**inherited, "SOURCE_DATE_EPOCH": str(value)}
