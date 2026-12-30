"""Run the DWARF reader with Generic's ELF and validation primitives."""
import importlib.util
import json
from pathlib import Path
import sys
from types import ModuleType

import identity
from provenance import need, sha, parse_json

SOURCE = Path(__file__).resolve().parent.parent/"vendor/dwarf/dwarf_identity.py"


def unused_catalog(*args, **kwargs):
    raise ValueError("DWARF adapter exposes the reader only")


def collect(query):
    # Keep the reader unchanged, and avoid loading unrelated
    # build/manifest code. Placement is verified in the Generic parent.
    modes = {key: inline for key, inline in (("subprograms", False), ("inline", True))
             if key in query["read"]}
    if not modes:
        return {}
    shared = ModuleType("shared")
    shared.file_sha, shared.require = sha, need
    sys.modules["shared"] = shared
    identity.catalog = unused_catalog
    spec = importlib.util.spec_from_file_location("_dwarf_reader", SOURCE)
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    rows = reader.dwarf_indices(Path(query["elf"]), set(query["names"]), [query["root"]], modes.values())
    return {key: rows[inline] for key, inline in modes.items()}


if __name__ == "__main__":
    print(json.dumps({role: collect(query) for role, query in parse_json(sys.stdin.read()).items()}))
