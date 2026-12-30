"""Recover exact linker spelling from read-only, retained GBS worker inputs."""

from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from identity import ELF, parse_map
from native_link import take_option
from provenance import artifact, descriptor, need, read, sha, write

EVIDENCE = Path("tmp/common-orderfile-v1/evidence")
QEMU = {40: "arm", 183: "aarch64"}


def approved_emulator(site, machine):
    from admission import tool

    arch = QEMU.get(machine)
    need(arch is not None, "no supported emulator for GBS linker architecture")
    emulator = Path(tool(site, "qemu")).resolve(strict=True)
    expected = site["tools"]["qemu"]
    output = subprocess.check_output([emulator, "--version"], text=True, stderr=subprocess.STDOUT, timeout=30)
    need(re.search(r"\bqemu-" + arch + r"(?:-static)?\s+version\b", output)
         and sha(emulator) == expected["sha256"], "site-approved QEMU does not match linker architecture or digest")
    return emulator


def map_coordinates(path):
    return [(r.row, r.output_row, r.output, r.input, r.address, r.size, r.alignment,
             [(address, line) for _, address, line in r.symbols])
            for r in parse_map(path.read_text()).values()]


def verify_projection(original_map, captured_elf, replay_map, replay_elf, raw_map, raw_elf):
    """Require an exact native replay and a spelling-only change in the second Map."""
    need(sha(replay_elf) == sha(raw_elf) == sha(captured_elf), "replayed ELF differs from captured link")
    need(sha(replay_map) == sha(original_map), "replayed default Map differs from captured link")
    need(map_coordinates(replay_map) == map_coordinates(raw_map), "mangled Map changes recorded positions")


def worker_inputs(root, side):
    elf, mapping = (artifact(root, side[key]).resolve() for key in ("elf", "map"))
    ev = elf.parent.parent
    need(ev.parts[-len(EVIDENCE.parts):] == EVIDENCE.parts and mapping.parent == elf.parent,
         "link evidence is outside a GBS worker")
    worker = ev.parents[len(EVIDENCE.parts) - 1]
    expected_path = "/" + str(elf.relative_to(worker))
    matches = []
    for path in ev.glob("*.json"):
        row = read(path)
        if (row.get("elf") == {"path": expected_path, "sha256": side["elf"]["sha256"]} and
                row.get("output_sha256") == side["elf"]["sha256"] and row.get("exit") == 0):
            matches.append((path, row))
    need(len(matches) == 1, "no unique GBS linker invocation for captured ELF")
    receipt, record = matches[0]
    linker = Path(record["linker"]["path"])
    need(linker.is_absolute() and ".." not in linker.parts, "invalid recorded GBS linker path")
    link_binary = (worker / linker.relative_to("/")).resolve(strict=True)
    need(link_binary.is_relative_to(worker) and sha(link_binary) == record["linker"]["sha256"],
         "retained GBS linker SHA256 differs")
    return elf, mapping, worker, receipt, record, link_binary


def recover_map(root, side, dest, *, site):
    elf, mapping, worker, receipt, record, linker = worker_inputs(root, side)
    output_options, options = take_option(record["actual_argv"], "-o")
    maps, options = take_option(options, "-Map")
    need(len(output_options) == 1 and maps == [mapping.name], "unexpected recorded GBS output arguments")
    need("--no-demangle" not in options and not any(a.startswith("@") for a in options),
         "recorded GBS invocation is not the captured default Map form")
    args = [arg for arg in options if not arg.startswith(("--reproduce=", "--dependency-file="))]
    image = ELF(linker)
    try:
        emulator = approved_emulator(site, image.machine)
    finally:
        image.data.close()
    dest.mkdir(parents=True)
    with TemporaryDirectory(dir=dest) as tmp:
        guest = "/tmp/orderfile-native-map"
        prefix = ["bwrap", "--unshare-all", "--die-with-parent", "--ro-bind", str(worker), "/",
                  "--tmpfs", "/tmp", "--ro-bind", str(worker / EVIDENCE.parent), "/tmp/common-orderfile-v1",
                  "--bind", tmp, guest, "--ro-bind", str(emulator), "/tmp/orderfile-qemu",
                  "--dev", "/dev", "--proc", "/proc", "--chdir", record["cwd"],
                  "/tmp/orderfile-qemu", record["linker"]["path"]]
        files = {}
        for mode in ("original", "mangled"):
            relative = f"{guest}/{mode}"
            flags = ["--no-demangle"] if mode == "mangled" else []
            argv = [*prefix, *args, *flags, "-o", relative + ".so", "-Map=" + relative + ".map"]
            with (dest / f"{mode}.log").open("w") as log:
                status = subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT).returncode
            need(status == 0, f"retained GBS {mode} map replay failed, see {dest}")
            files[mode] = Path(tmp) / f"{mode}.map", Path(tmp) / f"{mode}.so"
        verify_projection(mapping, elf, *files["original"], *files["mangled"])
        need(sha(emulator) == site["tools"]["qemu"]["sha256"], "QEMU changed during Map recovery")
        projected = dest / mapping.name
        projected.write_bytes(files["mangled"][0].read_bytes())
    write(dest / "proof.json", {"status": "PASS", "worker_link_receipt": descriptor(receipt),
                                "linker": descriptor(linker), "qemu": descriptor(emulator),
                                "elf": descriptor(elf), "original_map": descriptor(mapping),
                                "projected_map": descriptor(projected)})
    return {**side, "map": descriptor(projected)}


def retained_map(root, side, ref, site):
    proof_path = artifact(root, ref)
    proof = read(proof_path)
    base = proof_path.parent
    elf, original, _, link_receipt, _, linker = worker_inputs(root, side)
    projected = artifact(base, proof["projected_map"])
    need(proof["status"] == "PASS" and all(
        sha(artifact(base, proof[role])) == sha(expected)
        for role, expected in (("elf", elf), ("original_map", original),
                               ("worker_link_receipt", link_receipt), ("linker", linker))),
         "retained native Map proof differs from selected link")
    image = ELF(linker)
    try:
        emulator = approved_emulator(site, image.machine)
    finally:
        image.data.close()
    need(sha(artifact(base, proof["qemu"])) == sha(emulator)
         and map_coordinates(original) == map_coordinates(projected),
         "retained Map uses another emulator or changes physical coordinates")
    return {**side, "map": descriptor(projected)}
