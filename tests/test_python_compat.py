"""Host-only compatibility checks, run on both Python 3.10 and 3.11."""
import ast
import hashlib
from io import BytesIO
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "workflow/generic"))
from provenance import artifact, descriptor, sha, sha_stream
from replay import unpack


class PythonCompatibility(unittest.TestCase):
    def test_streaming_sha256_and_artifact_identity(self):
        data = bytes(range(256)) * 8193  # More than two chunks, with a partial final chunk.

        class ReadLimited(BytesIO):
            def read(self, size=-1):
                if not 0 < size <= 1024 * 1024:
                    raise AssertionError(f"whole-file read requested: {size}")
                return super().read(size)

        expected = hashlib.sha256(data).hexdigest()
        self.assertEqual(sha_stream(ReadLimited(data)), expected)
        with TemporaryDirectory() as tmp:
            file = Path(tmp) / "fixture.bin"
            file.write_bytes(b"")
            self.assertEqual(sha(file), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
            file.write_bytes(data)
            receipt = descriptor(file)
            self.assertEqual(receipt["sha256"], expected)
            self.assertEqual(artifact(file.parent, receipt), file)
            file.write_bytes(data + b"changed")
            with self.assertRaisesRegex(ValueError, "artifact SHA256 mismatch"):
                artifact(file.parent, receipt)

    def test_replay_closure_with_and_without_backported_tar_filter(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            closure = base / "link.tar"
            response = b"--chroot . -shared -Map frozen.map\n"
            with tarfile.open(closure, "w") as stream:
                directory = tarfile.TarInfo("capture")
                directory.type = tarfile.DIRTYPE
                stream.addfile(directory)
                row = tarfile.TarInfo("capture/response.txt")
                row.size = len(response)
                stream.addfile(row, BytesIO(response))
            release = {"map": base / "frozen.map", "objects": {}}
            for out in (base / "default", base / "fallback"):
                with self.subTest(mode=out.name):
                    if out.name == "fallback":
                        with patch.object(tarfile, "data_filter", None, create=True):
                            path, digest = unpack(closure, out, release)
                    else:
                        path, digest = unpack(closure, out, release)
                    self.assertEqual((path / "response.txt").read_bytes(), response)
                    self.assertEqual(digest, hashlib.sha256(response).hexdigest())

    def test_tar_fallback_rejects_non_data_and_unsafe_paths(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            for index, (name, kind) in enumerate((("../outside", tarfile.REGTYPE),
                                                   ("/outside", tarfile.REGTYPE),
                                                   ("capture/link", tarfile.SYMTYPE))):
                with self.subTest(name=name):
                    closure = base / f"unsafe-{index}.tar"
                    with tarfile.open(closure, "w") as stream:
                        row = tarfile.TarInfo(name)
                        row.type = kind
                        stream.addfile(row)
                    out = base / f"out-{index}"
                    with patch.object(tarfile, "data_filter", None, create=True):
                        with self.assertRaisesRegex(ValueError, "unsafe LLD archive member"):
                            unpack(closure, out, {"map": base / "frozen.map", "objects": {}})
                    self.assertEqual(list(out.iterdir()), [])
            self.assertFalse((base / "outside").exists())

    def test_common_runtime_sources_parse_as_python_310(self):
        scope = ("workflow", "tools/package-capture", "packages")
        sources = [file for folder in scope for file in (ROOT / folder).rglob("*.py")]
        sources.append(ROOT / "benchmark/physical-device.py")
        for file in sources:
            with self.subTest(module=file.relative_to(ROOT)):
                tree = ast.parse(file.read_bytes(), filename=str(file), feature_version=(3, 10))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Attribute) and node.attr == "file_digest":
                        self.fail("hashlib.file_digest is unavailable in Python 3.10")
                    if isinstance(node, ast.ImportFrom) and node.module == "hashlib":
                        self.assertNotIn("file_digest", [alias.name for alias in node.names])
