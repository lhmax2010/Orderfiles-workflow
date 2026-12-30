"""Scan the autonomous release tree, then seal and check its complete inventory."""

import argparse
import bz2
import gzip
import lzma
from hashlib import sha256
import ipaddress
import io
import json
import sys
from pathlib import Path
import re
import tarfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"workflow/generic"))
from provenance import read

AUDIT = "PUBLIC_RELEASE_AUDIT.json"
MANIFEST = "RELEASE_MANIFEST.json"
SUMS = "SHA256SUMS"
GENERATED = {AUDIT, MANIFEST, SUMS}
MANUAL_CATEGORIES = ("private_names_and_site_specific_terms", "non_text_payload_semantics",
                     "archive_member_payload_and_provenance")
FORBIDDEN_PATHS = ("/" + "home" + "/", "/" + "opt" + "/nvme-home/", "experiments" + "/")
MAIL = re.compile(r"(?<![\w.+-])[\w.%+-]+@(?:[\w.-]+\.[A-Za-z]{2,}|localhost)\b")
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
PRIVATE = tuple(ipaddress.IPv4Network((base, prefix))
                for base, prefix in ((10 << 24, 8), (172 << 24 | 16 << 16, 12), (192 << 24 | 168 << 16, 16)))
HOST = re.compile(r"(?i)\b(?:[a-z0-9_-]+\.)+(?:internal|intranet|lan|corp)\b")
IPV6 = re.compile(r"(?i)(?<![\w:])(?:[\da-f]{0,4}:){2,}[\da-f:.]*(?:%[\w.-]+)?")
PRIVATE_V6 = (ipaddress.IPv6Network((0xfc << 120, 7)), ipaddress.IPv6Network((0xfe80 << 112, 10)))
DOCUMENTATION = tuple(ipaddress.ip_network(prefix) for prefix in
                      (".".join(("192", "0", "2", "0")) + "/24",
                       ".".join(("198", "51", "100", "0")) + "/24",
                       ".".join(("203", "0", "113", "0")) + "/24",
                       "2001" + ":db8::/32"))
BUILD_ROOT = re.compile(
    r"(?<![\w./*])/(?:builds?|buildroot|workspace|workspaces|mnt/(?:builds?|ci|workers?)|"
    r"opt/(?:builds?|workers?|ci)|var/lib/(?:jenkins|gbs|builds?))/(?!\s)[\w./+-]+", re.I)
CREDENTIAL = re.compile(
    r"""(?im)(?<![\w.-])(?:[\w-]+[_-])?(?:pass(?:word|wd)|secret|credential|(?:api|access|private)[_-]?key|token)"""
    r"""["']?\s*[:=]\s*["']?([\w+/@.-]{8,})(?=["'\s,;}]|$)""")


def sha(path):
    with path.open("rb") as stream:
        digest = sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def payload(root):
    entries = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if "__pycache__" in path.parts or path.suffix in (".pyc", ".pyo"):
            continue
        if path.relative_to(root).parts[0] == ".git":
            continue  # a clone whose root is the release tree keeps Git metadata here
        if path.is_symlink():
            raise ValueError(f"release contains symlink at {relative}")
        if path.is_file():
            entries[relative] = path
    return entries


MAX_ARCHIVE_BYTES = 128 * 1024 * 1024


def read_member(stream, budget, size=None):
    if size is not None and (size < 0 or size > budget[0]):
        raise ValueError("archive member byte limit exceeded")
    blob = stream.read(budget[0] + 1 if size is None else size)
    if len(blob) > budget[0] or (size is not None and len(blob) != size):
        raise ValueError("archive member truncated or over byte limit")
    budget[0] -= len(blob)
    return blob


def archive_contents(blob, budget):
    def decode(value):
        return value.decode("utf-8", "surrogateescape")

    if zipfile.is_zipfile(io.BytesIO(blob)):
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            headers, members = [decode(archive.comment)], []
            for item in archive.infolist():
                headers.extend((item.filename, decode(item.comment)))
                if not item.is_dir():
                    with archive.open(item) as stream:
                        members.append(read_member(stream, budget, item.file_size))
            return "zip", headers, members

    if blob.startswith((b"!<arch>\n", b"!<thin>\n")):
        headers, members, offset = [], [], 8
        thin = blob.startswith(b"!<thin>")
        while offset < len(blob):
            header = blob[offset:offset+60]
            if len(header) != 60 or header[58:60] != b"`\n":
                raise ValueError("invalid ar header")
            label, size = header[:16].strip(), int(header[48:58])
            offset += 60
            metadata = label in (b"/", b"//", b"/SYM64/")
            name_bytes = int(label[3:]) if label.startswith(b"#1/") else 0
            stored = size if metadata or not thin else 0
            if size < 0 or name_bytes > stored or offset + stored > len(blob):
                raise ValueError("invalid ar member range")
            headers.append(decode(blob[offset:offset+(size if label == b"//" else name_bytes)] or label))
            if not metadata and not thin:
                with io.BytesIO(blob) as stream:
                    stream.seek(offset + name_bytes)
                    members.append(read_member(stream, budget, size - name_bytes))
            offset += stored + stored % 2
        return "thin ar" if thin else "ar", headers, members

    codecs = ((b"\x1f\x8b", gzip.open), (b"BZh", bz2.open), (b"\xfd7zXZ", lzma.open))
    compressed = next((decoder for magic, decoder in codecs if blob.startswith(magic)), None)
    if compressed or blob[257:262] == b"ustar":
        try:
            with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as archive:
                headers, members = [], []
                for item in archive:
                    headers.extend((item.name, item.linkname, item.uname, item.gname, *item.pax_headers.values()))
                    if item.isfile():
                        with archive.extractfile(item) as stream:
                            members.append(read_member(stream, budget, item.size))
                return "tar", headers, members
        except tarfile.ReadError:
            if compressed is None:
                raise
            with compressed(io.BytesIO(blob), mode="rb") as stream:
                return "compressed", [], [read_member(stream, budget)]
    return None, [], []


def archive_scopes(blob, budget, depth=0):
    kind, headers, members = archive_contents(blob, budget)
    if kind is None:
        return
    if depth >= 8 or kind == "thin ar":
        raise ValueError("archive has unscannable nesting or external members")
    yield "archive_header", "\n".join(headers)
    for member in members:
        yield "archive_member", member.decode("utf-8", "surrogateescape")
        yield from archive_scopes(member, budget, depth + 1)


def scan(files, identifiers, manual=None, documentation=None):
    violations = []
    if manual is None:
        manual = {}
    if documentation is None:
        documentation = {}
    for name, p in files.items():
        blob = p.read_bytes()
        content = blob.decode("utf-8", errors="surrogateescape")
        if any(0xdc80 <= ord(char) <= 0xdcff or (ord(char) < 32 and char not in "\n\r\t\f") for char in content):
            manual.setdefault("non_text_payload_semantics", []).append(name)
        scopes = [("payload", name + "\n" + content)]
        try:
            scopes.extend(archive_scopes(blob, [MAX_ARCHIVE_BYTES]))
        except (OSError, ValueError, EOFError, tarfile.TarError, zipfile.BadZipFile, RuntimeError):
            violations.append({"file": name, "scope": "archive", "rule": "unscannable_archive", "matches": 1})
        if len(scopes) > 1:
            manual.setdefault("archive_member_payload_and_provenance", []).append(name)
        for scope, text in scopes:
            addresses = set()
            for value in (*IPV4.findall(text), *IPV6.findall(text)):
                # A bare C++ scope delimiter has no address digits.
                if value == "::":
                    continue
                try:
                    addresses.add(ipaddress.ip_address(value.split("%", 1)[0]))
                except ValueError:
                    continue
            allowed = {addr for addr in addresses if name.startswith(("tests/", "examples/"))
                       and any(addr.version == net.version and addr in net for net in DOCUMENTATION)}
            if allowed:
                documentation[name] = sorted(set(documentation.get(name, ())) |
                                             {f"IPv{addr.version}:{addr.packed.hex()}" for addr in allowed})
            remaining = addresses - allowed
            findings = {
                "host_path_or_experiment_reference": sum(text.count(path) for path in FORBIDDEN_PATHS),
                "email": len(MAIL.findall(text)),
                "private_address": sum(addr.version == 4 and is_private(str(addr)) for addr in remaining),
                "local_ipv6": sum(addr.version == 6 and is_local_v6(str(addr)) for addr in remaining),
                "unapproved_address": sum(not (addr.version == 4 and is_private(str(addr))
                                               or addr.version == 6 and is_local_v6(str(addr)))
                                          for addr in remaining),
                "build_root": len(BUILD_ROOT.findall(text)),
                "credential_assignment": sum(not re.match(r"(?:replace|placeholder|redacted|example|synthetic)", value, re.I)
                                             for value in CREDENTIAL.findall(text)),
                "internal_hostname": len(HOST.findall(text)),
                "private_identifier": sum(len(re.findall(r"(?<!\w)" + re.escape(item.casefold()) + r"(?!\w)", text.casefold()))
                                          for item in identifiers),
            }
            violations.extend({"file": name, "scope": scope, "rule": check, "matches": count}
                              for check, count in findings.items() if count)
    return violations


def is_private(value):
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(addr in network for network in PRIVATE)


def is_local_v6(value):
    try:
        addr = ipaddress.IPv6Address(value.split("%", 1)[0])
    except ValueError:
        return False
    return any(addr in network for network in PRIVATE_V6)


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def check(root, identifiers, expected_sha256=None):
    files = payload(root)
    if expected_sha256 is not None and (not re.fullmatch(r"[0-9a-f]{64}", expected_sha256)
                                       or sha(files[SUMS]) != expected_sha256):
        raise ValueError("out-of-band SHA256SUMS digest differs")
    manifest = read(files[MANIFEST])
    actual = {name: sha(p) for name, p in files.items() if name not in (MANIFEST, SUMS)}
    lines = [line.split("  ", 1) for line in files[SUMS].read_text().splitlines()]
    signed = {name: digest for digest, name in lines}
    if (manifest["sha256"] != actual or manifest["file_count"] != len(actual)
            or len(lines) != len(signed) or signed != {**actual, MANIFEST: sha(files[MANIFEST])}):
        raise ValueError("release inventory mismatch")
    violations = scan(files, identifiers)
    if violations:
        raise ValueError("release scan failed in " + ", ".join(sorted({row["file"] for row in violations})))
    manual = {name: [] for name in MANUAL_CATEGORIES}
    payload_files = {name: p for name, p in files.items() if name not in GENERATED}
    documentation = {}
    scan(payload_files, identifiers, manual, documentation)
    audit = read(files[AUDIT])
    if (audit.get("status") != "PASS" or audit.get("violations") != []
            or audit.get("documentation_addresses") != documentation
            or audit.get("files_scanned") != len(payload_files) or audit.get("manual_review") != manual):
        raise ValueError("public audit differs from the release payload")
    return len(signed)


def seal(root, identifiers):
    files = {name: p for name, p in payload(root).items() if name not in GENERATED}
    manual = {name: [] for name in MANUAL_CATEGORIES}
    documentation = {}
    violations = scan(files, identifiers, manual, documentation)
    write(root/AUDIT, {"schema": "orderfile-public-audit-v1", "release": "v1.2",
                       "status": "FAIL" if violations else "PASS", "files_scanned": len(files),
                       "scope": "release payload; generated metadata independently scanned during verification",
                       "private_identifier_count": len(identifiers),
                       "manual_review": manual,
                       "documentation_addresses": documentation,
                       "synthetic_test_address_usage": {
                           "tests/device_sdb_selftest.py": "IPv4 endpoint parsing and mocked reconnect",
                           "tests/test_device_v12.py": "IPv4 endpoint parsing with mocked SDB transport",
                           "tests/test_fx4.py": "IPv4 and IPv6 text generated to exercise scanner boundaries",
                       },
                       "archive_metadata": "archive headers and member payloads scanned recursively without lossy decoding",
                       "violations": violations})
    if violations:
        raise ValueError("release scan failed, inspect the audit")
    actual = {name: sha(p) for name, p in files.items()}
    actual[AUDIT] = sha(root/AUDIT)
    write(root/MANIFEST, {"name": "Common Orderfile Workflow v1.2", "historical_v11_commit": "70e870c",
                        "public_redistribution": "PENDING_EXPLICIT_AUTHORIZATION", "file_count": len(actual),
                        "python_versions": ["3.10", "3.11"], "sha256": actual})
    actual[MANIFEST] = sha(root/MANIFEST)
    (root/SUMS).write_text("".join(f"{digest}  {p}\n" for p, digest in sorted(actual.items())))
    return check(root, identifiers)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--private-identifiers", type=Path, help="local denylist; values never go into receipts")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--expected-sha256", help="approved out-of-band SHA256SUMS digest for --check")
    args = parser.parse_args()
    identifiers = set(args.private_identifiers.read_text().splitlines()) - {""} if args.private_identifiers else set()
    if args.expected_sha256 is not None and not args.check:
        parser.error("--expected-sha256 requires --check")
    try:
        count = check(args.root, identifiers, args.expected_sha256) if args.check else seal(args.root, identifiers)
    except (OSError, ValueError) as error:
        parser.exit(1, f"release: {error}\n")
    print(f"Public audit and {count} SHA256 entries PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
