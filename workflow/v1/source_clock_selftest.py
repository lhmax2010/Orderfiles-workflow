#!/usr/bin/env python3
"""Offline checks for the stock compiler clock and its actual wrapper injection."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"generic"))
from provenance import read
from source_clock import DEVIATION, compiler_environment, epoch, stock_clock, timestamps


def main():
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        first, second = (root/name for name in ("one", "two"))
        stamp = "Dec  9 2026 13:45:57"
        first.write_bytes(b"x\0" + stamp.encode() + b"\0" + stamp.encode() + b"\0")
        second.write_bytes(b"x\0")
        utc = stock_clock((first, second))
        assert timestamps(first) == {stamp} and timestamps(second) == set()
        assert utc == {"status": DEVIATION, "timestamp": stamp, "zone": "UTC", "epoch": 1796823957}
        assert epoch(stamp, "KST") == 1796791557
        assert stock_clock((second,)) is None
        assert compiler_environment(None, {"PATH": "x"}) is None
        second.write_bytes(b"Dec  9 2026 15:21:48\0")
        try:
            stock_clock((first, second))
        except ValueError as error:
            assert stamp in str(error) and "Dec  9 2026 15:21:48" in str(error)
        else:
            raise AssertionError("different SRPM timestamps accepted")

        wrapped, original = (root/name for name in ("wrapped", "original"))
        wrapped.mkdir()
        original.mkdir()
        alias = wrapped/"clang"
        alias.symlink_to(HERE/"cc-wrapper")
        actual = original/"clang"
        actual.write_text('#!/bin/sh\nprintf "%s\\n" "${SOURCE_DATE_EPOCH-unset}" > "$2"\n')
        actual.chmod(0o755)
        env = {**os.environ, "PATH": os.pathsep.join(map(str, (wrapped, original, "/usr/bin", "/bin")))}
        config = root/"link.json"
        env["ORDERFILE_LINK_CONFIG"] = str(config)
        compiler = {"path": str(actual), "sha256": hashlib.sha256(actual.read_bytes()).hexdigest()}
        config.write_text(json.dumps({"compilers": {"clang": compiler}, "stage": "clock",
                                      "source_date_epoch": utc, "instrument_objects": [],
                                      "evidence": str(root/"evidence")}))
        for filename in ("first.o", "second.o"):
            output = root/filename
            subprocess.run([sys.executable, "-B", alias, "-o", output, "-c", "arbitrary.cpp"],
                           env=env, check=True)
            assert output.read_text() == "1796823957\n"
        rows = [read(p) for p in (root/"evidence/compile").glob("*/record.json")]
        assert len(rows) == 2 and {r["source_date_epoch"] for r in rows} == {1796823957}
        assert not any(r["instrumented"] or any(a.startswith("--ld-path") for a in r["argv"]) for r in rows)

        linker = original/"ld.lld"
        linker.write_text('#!/bin/sh\nprintf "LLD test\n"\n')
        linker.chmod(0o755)
        actual.write_text(f'#!/bin/sh\ncase "$2" in\n'
                          f'  "-###") printf \'"{linker}" "-o" "a.out"\n\';;\n'
                          '  --ld-path=*) printf "%s\n" "$2" > a.out;;\n'
                          '  *) exit 1;;\nesac\n')
        compiler["sha256"] = hashlib.sha256(actual.read_bytes()).hexdigest()
        config.write_text(json.dumps({"compilers": {"clang": compiler}, "stage": "observe",
                                      "lld_sha256": hashlib.sha256(linker.read_bytes()).hexdigest(),
                                      "build_root": str(root), "targets": []}))
        subprocess.run([sys.executable, "-B", alias, "CMakeCCompilerId.c"], cwd=root, env=env, check=True)
        assert (root/"a.out").read_text().strip() == "--ld-path=" + str(HERE/"ld-wrapper")
    print("PASS stock timestamp, UTC/KST epochs, wrapper compiler environment, and mixed timestamps")


if __name__ == "__main__":
    main()
