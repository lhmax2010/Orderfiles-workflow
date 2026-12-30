"""Publish a new order namespace without changing existing signed bytes."""

import csv
from contextlib import contextmanager, nullcontext
import fcntl
import os
from pathlib import Path
import re
from shutil import copytree
from tempfile import TemporaryDirectory

from metrics import tsv
from provenance import artifact, read, need, publish, sha, write


def check_orders(root, original):
    need(root.is_dir() and not root.is_symlink(), "catalogue must be a real directory")
    files = sorted(root.rglob("*"))
    need(not any(path.is_symlink() for path in files), "catalogue contains symlinks")
    checksums = (root / "SHA256SUMS").read_text()
    entries = [line.split(maxsplit=1) for line in checksums.splitlines() if line]
    signed = {path.removeprefix("./"): digest for digest, path in entries}
    found = {path.relative_to(root).as_posix(): sha(path) for path in files if path.is_file() and path.suffix == ".order"}
    need(len(entries) == len(signed) and signed == found
         and all(signed.get(path) == digest for path, digest in original.items()),
         "published orderfile checksum inventory differs")
    with (root/"SOURCES.tsv").open(newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        need(reader.fieldnames == ["copy", "original"], "unexpected root order provenance format")
        rows = list(reader)
    need(len(rows) == len(signed) and {row["copy"] for row in rows} == signed.keys()
         and all(not row.get(None) and row["original"] and Path(row["original"]).is_absolute() for row in rows),
         "root order provenance inventory differs")
    return checksums, found


def sync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def catalogue_lock(root):
    mutex = root.parent/("." + root.name.lstrip(".") + "-publish.lock")
    with mutex.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def publish_orders(root, original, signed_orders, namespace, *, receipt=None, locked=False):
    relative = Path(namespace)
    safe = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]*")
    need(not relative.is_absolute() and len(relative.parts) == 2 and relative.as_posix() == namespace
         and all(safe.fullmatch(part) for part in relative.parts)
         and all(safe.fullmatch(name) for name in signed_orders),
         "invalid publication namespace or order name")
    with nullcontext() if locked else catalogue_lock(root):
        prior_text, prior = check_orders(root, original)
        additions = {f"{relative}/{name}.order": sha(order) for name, order in signed_orders.items()}
        if receipt is not None:
            need({Path(name).name: value for name, value in additions.items()} == receipt["sha256"],
                 "verified Release order bytes changed before publication")
        if not additions:
            return len(prior)
        group = root/relative
        if group.exists():
            current = {name: value for name, value in prior.items() if name.startswith(f"{relative}/")}
            need(additions == current, "namespace already exists with different publication")
            group_checks, _ = check_orders(group, {Path(name).name: value for name, value in additions.items()})
            need(group_checks, "published group receipt is empty")
            signing = group / "SIGNING.json"
            need(receipt is not None and signing.is_file() and not signing.is_symlink(),
                 "existing namespace has no comparable SIGNING.json")
            saved = read(signing)
            need(saved.get("status") == receipt.get("status") == "PASS"
                 and saved.get("sha256") == receipt.get("sha256")
                 and saved.get("inputs") == receipt.get("inputs") and saved.get("route") == receipt.get("route"),
                 "existing namespace signing inventory differs")
            extra = ("training", "collected") if "inputs" in receipt else ()
            for role in ("release", "validation", "report", *extra):
                need(role in saved and role in receipt
                     and sha(artifact(group, saved[role])) == sha(artifact(group, receipt[role])),
                     f"existing namespace {role} reference differs")
            return len(prior)
        with TemporaryDirectory(prefix=".orders-", dir=root.parent) as tmp:
            staged = Path(tmp)/"catalogue"
            copytree(root, staged)
            target = staged/relative
            target.parent.mkdir(exist_ok=True)
            pending = Path(tmp)/"group"
            pending.mkdir()
            origins = []
            for elf, order in sorted(signed_orders.items()):
                name = elf + ".order"
                (pending/name).write_bytes(order.read_bytes())
                origins.append((f"{relative}/{name}", str(order.absolute())))
            (pending/"SHA256SUMS").write_text("".join(
                f"{digest}  {Path(name).name}\n" for name, digest in sorted(additions.items())))
            tsv(pending/"SOURCES.tsv", "copy original", ((Path(name).name, src) for name, src in origins))
            check_orders(pending, {Path(name).name: digest for name, digest in additions.items()})
            if receipt is not None:
                write(pending/"SIGNING.json", receipt)
            pending.rename(target)
            (staged/"SHA256SUMS").write_text(prior_text + "".join(
                f"{digest}  {name}\n" for name, digest in sorted(additions.items())))
            prior_sources = (staged/"SOURCES.tsv").read_text()
            need(prior_sources.endswith("\n"), "root sources file has no final newline")
            (staged/"SOURCES.tsv").write_text(prior_sources + "".join(
                f"{name}\t{src}\n" for name, src in origins))
            check_orders(staged, {**prior, **additions})
            for path in sorted(staged.rglob("*"), key=lambda part: -len(part.parts)):
                sync(path)
            sync(staged)
            publish(staged, root, "SHA256SUMS")
            sync(root.parent)
        return len(prior) + len(additions)


def fallback_differences(actual, ordered_paths, baseline):
    need(actual.keys() <= baseline.keys() and ordered_paths <= actual.keys(),
         "shared RPM scope differs from the admitted A baseline")
    return {path: {"release_sha256": actual[path], "required_A_sha256": baseline[path]}
            for path in actual.keys() - ordered_paths if actual[path] != baseline[path]}
