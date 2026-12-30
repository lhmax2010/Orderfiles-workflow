"""The exact interpreter, tools, transitive readers and input files used by a generation."""
from importlib.util import find_spec
from pathlib import Path
import re
import sys

from provenance import command, need, read, sha

HERE = Path(__file__).resolve().parent
VALIDATOR = HERE.parent/"vendor/validator"


def fingerprint(path):
    resolved = path.resolve(strict=True)
    return {"path": str(path.absolute()), "resolved_path": str(resolved), "sha256": sha(resolved)}


def dependency_lock(data):
    modules = {f"generic/{p.name}": p for p in sorted(HERE.glob("*.py")) if not p.name.startswith("test_")}
    modules.update({f"validator/{p}": VALIDATOR/p for p in ("elf.py", "layout.py")})
    if data.strategy == "google":
        for p in ("cluster.py", "LICENSE"):
            modules[f"chromium/{p}"] = HERE.parent/"vendor/chromium"/p
    if data.proofs:
        modules["dwarf/dwarf_identity.py"] = HERE.parent/"vendor/dwarf/dwarf_identity.py"
        spec = find_spec("elftools")
        need(spec is not None and spec.origin, "DWARF proof requires pyelftools")
        package = Path(spec.origin).parent
        for p in sorted(package.rglob("*.py")):
            modules[f"pyelftools/{p.relative_to(package).as_posix()}"] = p
    tools = {"python": {**fingerprint(Path(sys.executable)), "version": sys.version}}
    for key, path in (("llvm_profdata", data.profdata), ("lld", data.linker), ("readelf", data.readelf)):
        if path is None and key=="llvm_profdata":
            continue
        stdout = command([path, "--version"]).stdout
        if key in ("llvm_profdata", "lld"):
            # Fixed v2 inputs retain the original version contract.
            versions = getattr(data, "tool_versions", None) or read(HERE/"v2-tool-versions.json")
            need(re.search(r"(?<![\w.])" + re.escape(versions[key]) + r"(?![\w.])", stdout), "tool version differs from admission")
        tools[key] = {**fingerprint(path), "version": stdout.strip()}
    return {"schema": "generic-orderfile-dependency-lock-v1", "tools": tools,
            "modules": {label: fingerprint(path) for label, path in modules.items()},
            "inputs": {label: fingerprint(path) for label, path in sorted(data.files.items())}}
