"""Read and restore DALi hook files through verified guest paths."""

from base64 import b64decode
from hashlib import sha256
from io import BytesIO
from pathlib import PurePosixPath
from posixpath import normpath
import re
import shlex
import tarfile

from provenance import need

POLICY = "/etc/device-sec-policy"
CACHE = "/etc/ld.so.cache"
SHADER = str(PurePosixPath("/", "home", "owner", ".cache", "dali3_common_caches", "shader"))
HOOKS = (POLICY, CACHE, SHADER)
SMACK = {"SMACK64": "A", "SMACK64EXEC": "E", "SMACK64MMAP": "M", "SMACK64TRANSMUTE": "T"}
ARCHIVER = "LC_ALL=C /usr/bin/bsdtar"
q = shlex.quote


def resolve_hooks(sdb, *, cache_hook=SHADER, cache_aliases=None):
    aliases = ({SHADER, "/opt/usr" + SHADER} if cache_aliases is None and cache_hook == SHADER
               else {cache_hook, *(cache_aliases or ())})
    allowed = {POLICY: {POLICY}, CACHE: {CACHE}, cache_hook: aliases}
    need(len(allowed) == 3 and all(PurePosixPath(p).is_absolute() and str(PurePosixPath(p)) == p
                                 and p != "/" and ".." not in PurePosixPath(p).parts for p in aliases),
         "unsafe application cache hook configuration")
    need(all(not (path == member or path.startswith(member + "/") or member.startswith(path + "/"))
             for path in aliases for member in (POLICY, CACHE)), "application cache overlaps system hooks")
    paths = {str(prefix) for name in allowed
             for prefix in [PurePosixPath(name), *PurePosixPath(name).parents] if str(prefix) != "/"}
    paths.update(("/opt", "/opt/usr", "/opt/usr/home"))
    link_script = (
        f"for p in {shlex.join(sorted(paths))}; do "
        'if [ -L "$p" ]; then printf "L\\t%s\\t%s\\n" "$p" "$(readlink -- "$p")"; fi; done; '
        f"for p in {shlex.join(allowed)}; do "
        'if [ -e "$p" ]; then k=present; elif [ -L "$p" ]; then k=broken; else k=missing; fi; '
        'resolution=$(readlink -f -- "$p" 2>/dev/null) || resolution=; '
        'if [ -z "$resolution" ]; then resolution=$(readlink -m -- "$p"); fi; '
        'printf "R\\t%s\\t%s\\t%s\\n" "$p" "$resolution" "$k"; done'
    )
    roots, links, present = {}, {}, []
    for line in sdb.read(link_script).splitlines():
        kind, path, value, *presence = line.split("\t")
        if kind == "L":
            need(path in paths and path not in links, "unexpected hook symlink location")
            links[path] = value
        else:
            need(kind == "R" and path in allowed and value in allowed[path] and path not in roots,
                 "hook resolves outside its approved tree: " + path)
            roots[path] = value
            need(presence in (["present"], ["missing"]), "broken hook symlink: " + path)
            if presence == ["present"]:
                present.append(value)
    need(roots.keys() == allowed.keys() and len(present) == len(set(present)), "incomplete or aliased hook scope")
    return {"roots": roots, "links": links}, sorted(present)


def archive_receipt(raw, roots, present, *, cache_hook=SHADER):
    entries = {}
    with tarfile.open(fileobj=BytesIO(raw)) as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            location = "/" + str(name)
            need(not name.is_absolute() and ".." not in name.parts and location not in entries
                 and any(location == root or location.startswith(root + "/") for root in present),
                 "out-of-scope hook archive member: " + location)
            need(member.isfile() or member.isdir() or member.issym(), "unhandled hook file type: " + location)
            entry = {"type": "file" if member.isfile() else "directory" if member.isdir() else "symlink",
                     "mode": member.mode, "uid": member.uid, "gid": member.gid,
                     "smack": {attribute: member.pax_headers[f"SCHILY.xattr.security.{attribute}"]
                               for attribute in SMACK if f"SCHILY.xattr.security.{attribute}" in member.pax_headers}}
            if member.isfile():
                with archive.extractfile(member) as stream:
                    entry["sha256"] = sha256(stream.read()).hexdigest()
            if member.issym():
                entry["target"] = member.linkname
            entries[location] = entry
    need(set(present) <= entries.keys() and all(entries[p]["type"] != "symlink" for p in present),
         "hook archive root disappeared or changed to a symlink")
    for logical in (POLICY, CACHE):
        if roots[logical] in entries:
            need(entries[roots[logical]]["type"] == "file", "expected a regular hook file")
    cache = roots[cache_hook]
    if cache in entries:
        need(entries[cache]["type"] == "directory", "expected an application cache directory")
    for path, entry in entries.items():
        if entry["type"] == "symlink":
            need(not any(other.startswith(path + "/") for other in entries), "archive follows an internal symlink")
            target = normpath(str(PurePosixPath(path).parent / entry["target"]))
            need(target in entries and entries[target]["type"] != "symlink",
                 "hook symlink target is missing or outside the archive")
    return entries


def snapshot_hooks(sdb, *, cache_hook=SHADER, cache_aliases=None):
    layout, present = resolve_hooks(sdb, cache_hook=cache_hook, cache_aliases=cache_aliases)
    inputs = shlex.join(path.lstrip("/") for path in present)
    listing = f'for p in {inputs}; do find "$p" -print0 || exit 1; done' if inputs else ":"
    result = sdb.read(f"set -o pipefail; cd /; ({listing}) | LC_ALL=C sort -zu | "
                       f"{ARCHIVER} -c --format=paxr --xattrs --acls --fflags --numeric-owner "
                       "--no-recursion --null -T - -f - | base64", timeout=120)
    raw = b64decode("".join(result.splitlines()), validate=True)
    return {**layout, "entries": archive_receipt(raw, layout["roots"], present, cache_hook=cache_hook)}, raw


def restore_hooks(sdb, archive, expected, *, cache_hook=SHADER, cache_aliases=None):
    def inspect():
        return snapshot_hooks(sdb, cache_hook=cache_hook, cache_aliases=cache_aliases)[0]

    actual = inspect()
    need(all(actual[key] == expected[key] for key in ("roots", "links")), "hook ancestor symlink changed")
    wanted, current = expected["entries"], actual["entries"]
    for path in wanted.keys() & current.keys():
        old, new = wanted[path], current[path]
        need(old["type"] == new["type"] and old.get("target") == new.get("target"),
             "hook path type or symlink changed: " + path)
    excluded = [path for path, value in wanted.items() if value["type"] == "symlink"]
    need(all(path in current for path in excluded), "a backup hook symlink disappeared")
    extras = sorted(current.keys() - wanted.keys(), key=lambda p: -len(PurePosixPath(p).parts))
    for path in extras:
        sdb.remove(path, directory=current[path]["type"] == "directory")
    # Archive paths are already resolved. The recorded links are preserved.
    options = " ".join("--exclude=" + q(path.lstrip("/")) for path in excluded)
    if wanted:
        sdb.change(f"{ARCHIVER} -x -p --xattrs --acls --fflags --numeric-owner {options} "
                   f"-C / -f {q(archive)}", inspect, expected,
                   "restore hook archive", timeout=180)
    restored = inspect()
    for path, saved in wanted.items():
        extra = restored["entries"][path]["smack"].keys() - saved["smack"].keys()
        if extra:
            flags = "".join(SMACK[key] for key in sorted(extra))
            sdb.change(f"chsmack -{flags} {q(path)}",
                       lambda: inspect()["entries"][path]["smack"], saved["smack"],
                       "restore SMACK on " + path)
    ready = inspect()
    need(ready == expected, "hook contents or attributes differ after restore")
    return ready

def warm_manifest(stock, warmed, *, cache_hook=SHADER, suffix=".shader"):
    require_layout(stock, warmed)
    original, current = stock["entries"], warmed["entries"]
    need(original.keys() <= current.keys() and all(current[p] == entry for p, entry in original.items()),
         "stock hook entries changed during cache warmup")
    shader_root = PurePosixPath(stock["roots"][cache_hook])
    manifest = {}
    for path in sorted(current.keys() - original.keys()):
        entry = current[path]
        name = PurePosixPath(path)
        need(shader_root in name.parents and entry.get("type") == "file" and (suffix is None or name.suffix == suffix)
             and re.fullmatch(r"[a-f0-9]{64}", entry.get("sha256", "")) is not None
             and isinstance(entry.get("uid"), int) and isinstance(entry.get("gid"), int)
             and isinstance(entry.get("smack"), dict), "cache warmup added an unverified hook entry")
        manifest[path] = entry
    return manifest


def require_layout(expected, actual):
    need(actual["roots"] == expected["roots"] and actual["links"] == expected["links"],
         "hook path layout differs from its baseline")


def verify_warm_hooks(expected, observed):
    require_layout(expected, observed)
    wanted, actual = expected["entries"], observed["entries"]
    extra = actual.keys() - wanted.keys()
    missing = wanted.keys() - actual.keys()
    changed = sum(wanted[p] != actual[p] for p in wanted.keys() & actual.keys())
    need(not (extra or missing or changed),
         f"prewarmed hooks differ: {len(extra)} added, {len(missing)} missing, {changed} changed")
