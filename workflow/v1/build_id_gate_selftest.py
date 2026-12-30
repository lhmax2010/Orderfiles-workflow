#!/usr/bin/env python3
"""Offline negative witnesses for copied probes and each Build ID condition."""
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "generic"))
from build_id_gate import (INJECTED, NOTE, OPTION, check_a, check_b, check_c, check_d, configuration_probe)


def rejects(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError("invalid CMake probe accepted")


def main():
    checksum = "a" * 64
    linked = {"output": "pkg/build/CMakeFiles/CMakeScratch/TryCompile-test/cmTC_1", "exit": 0,
              "output_sha256": checksum, "selected": False}
    copy = "pkg/build/CMakeFiles/3.31/CMakeDetermineCompilerABI_CXX.bin"
    assert configuration_probe(copy, checksum, [linked])["linked_output"] == linked["output"]
    rejects(lambda: configuration_probe(copy, "b" * 64, [linked]))
    rejects(lambda: configuration_probe("pkg/lib/libcandidate.so", checksum, [linked]))
    duplicate = {**linked, "output": linked["output"].replace("cmTC_1", "cmTC_2")}
    rejects(lambda: configuration_probe(copy, checksum, [linked, duplicate]))
    ordinary = {**linked, "output": "pkg/lib/libcandidate.so", "selected": True}
    rejects(lambda: configuration_probe(copy, checksum, [linked, ordinary]))

    with TemporaryDirectory() as directory:
        root = Path(directory)
        original, packaged, changed = (root / name for name in ("original", "packaged", "changed"))
        original.write_bytes(b"pre-strip")
        packaged.write_bytes(b"packaged")
        changed.write_bytes(b"different")
        assert check_a(packaged, original, packaged)["status"] == "PASS"
        assert check_a(packaged, changed, packaged)["status"] == "PASS"
        assert check_a(packaged, original, changed)["status"] == "FAIL"

    ordinary = ["-shared", "foo.o"]
    augmented = [*ordinary, OPTION]
    assert check_b(ordinary, augmented, {"foo.o": checksum}, {"foo.o": checksum})["status"] == "PASS"
    assert check_b([*ordinary, "--dependency-file=x"], [*augmented, "-Map", "side.map"],
                   {"foo.o": checksum}, {"foo.o": checksum})["status"] == "PASS"
    assert check_b(ordinary, [*augmented, "--dependency-file", "unapproved"],
                   {"foo.o": checksum}, {"foo.o": checksum})["status"] == "FAIL"
    assert check_b(ordinary, [*augmented, "--icf=all"], {"foo.o": checksum}, {"foo.o": checksum})["status"] == "FAIL"
    assert check_b(ordinary, augmented, {"foo.o": checksum}, {"foo.o": "b" * 64})["status"] == "FAIL"

    shape = {"sections": {".text", ".relro_padding"}, "allocated": {".text": 12, ".relro_padding": 52},
             "functions": {("fn", 12)}, "nobits": {".relro_padding"}}
    changed = {**shape, "sections": {".text", NOTE, ".relro_padding"},
               "allocated": {".text": 12, NOTE: 36, ".relro_padding": 40}}
    assert check_c(shape, changed)["status"] == "PASS"
    assert check_c(shape, {**changed, "nobits": set()})["status"] == "FAIL"
    assert check_c(shape, {**changed, "allocated": {**changed["allocated"], ".text": 16}})["status"] == "FAIL"
    assert check_c(shape, {**changed, "sections": {".text", NOTE, ".unexpected"}})["status"] == "FAIL"
    assert check_c(shape, {**changed, "functions": {("fn", 16)}})["status"] == "FAIL"

    record = {"argv": ordinary, "actual_argv": [*augmented, "-Map=file"], "deviations": [INJECTED],
              "stock_no_build_id_sha256": checksum}
    assert check_d(record, "a" * 40, "b" * 40)["status"] == "PASS"
    assert check_d({**record, "actual_argv": [*ordinary, "--build-id=md5"]}, "a" * 40, "b" * 40)["status"] == "FAIL"
    assert check_d(record, "a" * 40, None)["status"] == "FAIL"
    print("PASS CMake copy witness and 4 negatives; Build ID (a–d) positives and negatives")


if __name__ == "__main__":
    main()
