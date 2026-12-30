"""Bind captured ar inputs using their full LLD Map labels."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "workflow/generic"))
from replay import unpack

PAYLOAD = b"object from the compiler"
MEMBER = "unit.o"
ARCHIVE = "libstatic.a"
LABEL = f"{ARCHIVE}({MEMBER})"
GUEST = Path("/guest/build")


def ar_entry(name, size, payload=b""):
    header = f"{name:16}{0:12}{0:6}{0:6}{0:8}{size:<10}`\n".encode()
    return header + payload + b"\n" * (len(payload) % 2)


def regular_archive(payload):
    return b"!<arch>\n" + ar_entry(MEMBER + "/", len(payload), payload)


class ArchiveBinding(unittest.TestCase):
    def bind(self, files, map_inputs, label=LABEL):
        with TemporaryDirectory() as temporary:
            work = Path(temporary)
            closure = work / "link.tar"
            link_map = work / "frozen.map"
            link_map.write_text("VMA LMA Size Align Out In Symbol\n100 100 40 1 .text\n"
                                + "".join(f"100 100 4 1         {name}:(.text)\n" for name in map_inputs))
            build = work / "build"
            release = {"map": link_map, "build_roots": {build: GUEST},
                       "objects": {label: {"tu": (build,), "sha256": sha256(PAYLOAD).hexdigest()}}}
            with tarfile.open(closure, "w") as stream:
                response = f"--chroot . -shared -Map frozen.map guest/build/{ARCHIVE}\n".encode()
                for name, payload in {**files, "response.txt": response}.items():
                    element = tarfile.TarInfo(f"link/{name}")
                    element.size = len(payload)
                    stream.addfile(element, BytesIO(payload))
            unpack(closure, work / "output", release)

    def test_regular_archive_binds_only_the_map_named_archive(self):
        self.bind({"guest/build/libstatic.a": regular_archive(PAYLOAD),
                   "guest/build/other.a": regular_archive(PAYLOAD)}, [LABEL, f"other.a({MEMBER})"])

    def test_thin_archive_resolves_relative_member_from_its_directory(self):
        name = "objects/unit.with.long.name.o"
        table = f"{name}/\n".encode()
        archive = b"!<thin>\n" + ar_entry("//", len(table), table) + ar_entry("/0", len(PAYLOAD))
        self.bind({"guest/build/libstatic.a": archive, f"guest/build/{name}": PAYLOAD},
                  [f"{ARCHIVE}({name})"], label=f"{ARCHIVE}({name})")

    def test_changed_member_bytes_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "Release ET_REL differs from captured closure"):
            self.bind({"guest/build/libstatic.a": regular_archive(PAYLOAD + b"!")}, [LABEL])

    def test_same_named_member_in_two_possible_archives_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "archive path is missing or ambiguous"):
            self.bind({"libstatic.a": regular_archive(PAYLOAD),
                       "guest/build/libstatic.a": regular_archive(PAYLOAD)}, [LABEL])

    def test_unextracted_member_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "archive member has no extracted input"):
            self.bind({"guest/build/libstatic.a": regular_archive(PAYLOAD)}, ["libstatic.a(other.o)"])
