"""Bind primary Meson/Ninja sources and live ET_REL inputs to an actual LLD Map."""
from pathlib import Path
import os
import shlex
import shutil
import subprocess
import tarfile

from identity import image, parse_map
from provenance import descriptor, need, read, sha, write


def dep_blocks(path):
    blocks = {}
    for line in path.read_text().splitlines():
        if line and not line[0].isspace():
            target, _, status = line.partition(": #deps ")
            need(status and target not in blocks, "invalid or duplicate Ninja dependency record")
            blocks[target] = []
        elif line.strip():
            blocks[target].append(line.strip())
    return blocks


def build_side(ev, worker, out, mode, *, object_prefix, map_name, closure_name, qemu):
    out.mkdir(parents=True)
    database = ev / "compile_commands.json"
    rows = [row for row in read(database) if row.get("output", "").startswith(object_prefix)]
    need(rows, "missing target TU compile commands")
    guest, = set(Path(row["directory"]) for row in rows)
    guest_tree = guest.parent
    real_cwd = worker / guest.relative_to("/")
    cwd = out / "tree" / guest.name
    ninja = out / "ninja-deps.txt"
    if mode == "baseline":
        command = [qemu, "-L", worker, worker/"usr/bin/ninja", "-t", "deps"]
        (out/"ninja-deps.argv").write_text(shlex.join(map(str, command)) + "\n")
        with ninja.open("w") as handle:
            subprocess.run(command, cwd=real_cwd, stdout=handle, check=True)
    else:
        shutil.copyfile(ev / ninja.name, ninja)
    deps = dep_blocks(ninja)
    labels = {row.input.rsplit(":(", 1)[0] for row in parse_map((ev / map_name).read_text()).values()}
    objects = []
    sources = {}
    flag = {"baseline": None, "entry": "-finstrument-function-entry-bare", "temporal": "-ftemporal-profile"}[mode]
    with tarfile.open(ev / closure_name) as closure:
        members = {}
        for entry in closure:
            if entry.isfile():
                _, _, name = entry.name.partition("/")
                need(name and name not in members and not Path(name).is_absolute() and ".." not in Path(name).parts,
                     "invalid LLD archive member")
                members[name] = entry
        for row in rows:
            key = row["output"]
            argv = shlex.split(row["command"])
            need(argv[argv.index("-o") + 1] == key and argv[argv.index("-c") + 1] == row["file"],
                 "actual compiler command disagrees with its compilation database")
            need({arg for arg in argv if arg in ("-finstrument-function-entry-bare", "-ftemporal-profile")}
                 == ({flag} if flag else set()) and "-disable-preinline" not in argv,
                 "unexpected Training instrumentation on an target TU")
            source_guest = Path(os.path.normpath(guest / row["file"]))
            logical = source_guest.relative_to(guest_tree)
            original_source = worker / source_guest.relative_to("/")
            sources[logical.as_posix()] = sha(original_source)
            if key not in labels:
                # Some compiled objects contribute no live input section after link GC.
                continue
            need(deps.get(key) and deps[key][0] == row["file"], "Ninja dependency log lacks the primary source")
            source = out / "tree" / logical
            source.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(original_source, source)
            obj = cwd / key
            obj.parent.mkdir(parents=True, exist_ok=True)
            member = (guest / key).relative_to("/").as_posix()
            with closure.extractfile(members[member]) as stream, obj.open("wb") as output:
                shutil.copyfileobj(stream, output)
            need(sha(obj) == sha(real_cwd / key), "ET_REL differs from the linked object retained in the build root")
            original = obj.with_suffix(".recorded.d")
            retained = real_cwd / argv[argv.index("-MF") + 1]
            if retained.is_file():
                shutil.copyfile(retained, original)
            else:
                # Ninja stores the compiler-captured prerequisites in .ninja_deps.
                original.write_text(f"{shlex.quote(key)}: {shlex.join(deps[key])}\n")
            dep = obj.with_suffix(".binding.d")
            dep.write_text(f"{shlex.quote(key)}: {shlex.quote(row['file'])}\n")
            objects.append({"map_label": key, "object": descriptor(obj), "tu": {
                "cwd": str(cwd), "id": logical.as_posix(), "source": descriptor(source),
                "depfile": descriptor(dep), "original_depfile": descriptor(original),
                "build_cwd": str(guest), "source_root": str(guest_tree),
            }})
    need(objects and len(objects) == len({x["map_label"] for x in objects}), "missing or duplicate target TU bindings")
    target = ev / "original.so"
    build_id, _ = image(target, 3)
    side = {"elf": descriptor(target), "map": descriptor(ev/map_name), "build_id": build_id, "objects": objects}
    if mode == "baseline":
        side["closure"] = descriptor(ev / closure_name)
    write(out / "build.json", {"mode": mode, "side": side, "guest_source_root": str(guest_tree),
                              "compiled_source_sha256": sources,
                              "ninja": descriptor(ninja), "compdb": descriptor(database),
                              "build_argv": descriptor(ev / "link.argv")})
    return side, guest_tree, out / "tree"
