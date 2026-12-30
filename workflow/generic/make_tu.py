"""Bind Make-built input objects to the exact captured LLD Map and TU."""
from pathlib import Path
import shlex

from identity import image, parse_map
from provenance import descriptor, need


def build_side(ev, soname):
    linked, mapping = ev/soname, ev/"final.map"
    recorded = Path((ev/"build-cwd.txt").read_text().strip())
    objects = {}
    for row in parse_map(mapping.read_text()).values():
        name, _ = row.input.rsplit(":(", 1)
        path = Path(name)
        if path.is_absolute():
            if not path.is_relative_to(recorded):
                continue
            path = path.relative_to(recorded)
        obj = ev/path
        dep = obj.with_suffix(".d")
        if path.suffix != ".o" or not dep.is_file() or not obj.is_file():
            continue
        if name in objects:
            continue
        rule = dep.read_text().replace("\\\n", " ").splitlines()[0]
        lhs, rhs = rule.split(":",1)
        target, = shlex.split(lhs)
        source = Path(shlex.split(rhs)[0])
        if source.is_absolute():
            source = source.relative_to(recorded)
        target = Path(target)
        if target.is_absolute():
            target = target.relative_to(recorded)
        need(target == path and (ev/source).is_file(), f"make depfile does not bind source and object: {name}")
        # Generic checks a Make rule against the extracted paths. Keep original .d and publish the normalized rule separately.
        adjusted = ev/(path.with_suffix(".input.d"))
        expected = f"{path}: {source}\n"
        if adjusted.exists():
            need(adjusted.read_text() == expected, "normalized depfile changed")
        else:
            adjusted.write_text(expected)
        objects[name] = {"map_label": name, "object": descriptor(obj), "tu":
                         {"cwd": str(ev), "id": str(source), "source": descriptor(ev/source),
                          "depfile": descriptor(adjusted), "original_depfile": descriptor(dep),
                          "build_cwd": str(recorded)}}
    need(objects, f"GBS evidence lacks object/TU bindings: {ev.name}")
    return {"elf": descriptor(linked), "map": descriptor(mapping), "build_id": image(linked, 3)[0],
            "objects": list(objects.values())}

