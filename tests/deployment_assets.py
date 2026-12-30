"""Run positive and ELF-derived negative deployment cases on the retained Baseline."""
import argparse
from pathlib import Path
from struct import pack_into
from tempfile import TemporaryDirectory

from deployment import ELF, deployment_sections as check


def deployment_sections(link, rpm, log):
    return check(link, rpm, log, package="glib2", rpm_arch="arm", libdir="usr/lib",
                 build_directories=("glib", "gobject", "gio", "gmodule"))


def section(elf, name):
    return next((i, s) for i, s in enumerate(elf.sections) if s.name == name)


def require_rejection(link, rpm, log, expected):
    try:
        deployment_sections(link, rpm, log)
    except ValueError as error:
        if expected not in str(error):
            raise
        return
    raise AssertionError(f"deployment accepted a mutation: {expected}")


def run(lane):
    log = (lane/"gbs.log").read_text()
    for name in ("glib", "gobject", "gio", "gmodule"):
        link = lane/"link-evidence"/name/f"lib{name}-2.0.so.0.8000.5"
        rpm = lane/"extracted/usr/lib"/f"lib{name}-2.0.so.0"
        proof = deployment_sections(link, rpm, log)
        assert proof["status"] == "PASS"
        assert proof["dynamic"]["status"] == (
            "BYTE_IDENTICAL" if name == "glib" else "VERIFIED_MESON_BUILD_RUNPATH_REMOVAL")

    link = lane/"link-evidence/gobject/libgobject-2.0.so.0.8000.5"
    rpm = (lane/"extracted/usr/lib/libgobject-2.0.so.0").resolve()
    proof = deployment_sections(link, rpm, log)
    left, right = ELF(link), ELF(rpm)
    with TemporaryDirectory(prefix="deployment-negatives.") as folder:
        changed_link, changed_rpm = (Path(folder)/f"mutated-{role}"/link.name for role in ("link", "rpm"))
        for path in (changed_link, changed_rpm):
            path.parent.mkdir()
        try:
            index, dynamic = section(right, ".dynamic")
            data = bytearray(right.data)
            tag, value = right.unpack("II", dynamic.offset)
            assert tag == 1
            pack_into("<I", data, dynamic.offset + 4, value + 1)
            changed_rpm.write_bytes(data)
            require_rejection(link, changed_rpm, log, "dynamic entries changed")

            data = bytearray(right.data)
            data[dynamic.offset:dynamic.offset + 16] = data[dynamic.offset + 8:dynamic.offset + 16] + data[dynamic.offset:dynamic.offset + 8]
            changed_rpm.write_bytes(data)
            require_rejection(link, changed_rpm, log, "dynamic entries changed")

            removed, = proof["dynamic"]["removed"]
            for elf, path in ((left, changed_link), (right, changed_rpm)):
                data = bytearray(elf.data)
                _, dynstr = section(elf, ".dynstr")
                end = dynstr.offset + removed["string_offset"] + len(removed["value"])
                data[end-4:end] = b"junk"
                path.write_bytes(data)
            require_rejection(changed_link, changed_rpm, log, "outside the verified build directories")

            data = bytearray(right.data)
            shoff, = right.unpack("I", 32)
            shwidth, = right.unpack("H", 46)
            pack_into("<I", data, shoff + index*shwidth + 20, dynamic.size - 8)
            changed_rpm.write_bytes(data)
            require_rejection(link, changed_rpm, log, "section metadata")

            data = bytearray(right.data)
            pack_into("<I", data, dynamic.offset + dynamic.size - 4, 1)
            changed_rpm.write_bytes(data)
            require_rejection(link, changed_rpm, log, "exact DT_NULL transformation")
        finally:
            left.data.close()
            right.data.close()
    require_rejection(link, rpm, log.replace("--build-id-seed", "--no-observed-seed"),
                      "without unique observed target seed")
    print("4 real GLib pairs accepted, 6 real-artifact-derived negative cases rejected")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lane", type=Path)
    run(parser.parse_args().lane)
