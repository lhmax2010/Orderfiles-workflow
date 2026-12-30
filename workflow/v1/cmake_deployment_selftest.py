#!/usr/bin/env python3
"""Offline tests for CMake edit and install-link admission."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"generic"))

from build import bind_compile_record, installed_payload_receipt, verify_dep_target, verify_link_targets
from cmake_deployment import EDIT, install_command, require_same_edit, verify_edit_bytes
from injection import stage_spec
from provenance import sha


def rejected(fn, reason):
    try:
        fn()
    except ValueError as error:
        assert reason in str(error), error
    else:
        raise AssertionError(f"accepted invalid evidence: {reason}")


def main():
    old, wanted = "/usr/lib:/work/SRPM/build:", "/usr/lib"
    before = b"exterior" + old.encode() + b"\0tail"
    edited = b"exterior" + wanted.encode() + b"\0" * (len(old) - len(wanted) + 1) + b"tail"
    original, replacement = (8, old), (8, wanted)
    assert verify_edit_bytes(before, edited, original, replacement, wanted) == [8, 8 + len(old) + 1]
    rejected(lambda: verify_edit_bytes(before, edited[:-1] + b"!", original, replacement, wanted), "outside")
    rejected(lambda: verify_edit_bytes(before, edited, original, (8, "/opt/lib"), wanted), "installation RUNPATH")

    source = Path("/work/SRPM/build/plugin.so")
    install = Path("/usr/lib/plugin.so")
    text = ('file(INSTALL DESTINATION "/usr/lib" TYPE SHARED_LIBRARY FILES "/work/SRPM/build/plugin.so")\n'
            'file(RPATH_CHANGE FILE "$ENV{DESTDIR}/usr/lib/plugin.so" OLD_RPATH "/work/SRPM/build:" NEW_RPATH "")')
    log = ("[ 12s] Executing(%install): /bin/sh\n"
           "[ 12s] + /bin/make DESTDIR=/rpmbuild/BUILDROOT/test install\n"
           "[ 13s] -- Installing: /rpmbuild/BUILDROOT/test/usr/lib/plugin.so\n")
    command = install_command(text, log, source, install, Path("/work"))
    versioned = source.with_name("plugin.so.3.0.0")
    alias = install.with_name("plugin.so.3")
    loop = (
        f'file(INSTALL DESTINATION "/usr/lib" TYPE SHARED_LIBRARY FILES "{versioned}" '
        f'"{versioned.with_name(alias.name)}")\n'
        'foreach(file "$ENV{DESTDIR}/usr/lib/plugin.so.3.0.0" "$ENV{DESTDIR}/usr/lib/plugin.so.3")\n'
        '  if(EXISTS "${file}" AND NOT IS_SYMLINK "${file}")\n'
        '    file(RPATH_CHANGE FILE "${file}" OLD_RPATH "/work/SRPM/build:" NEW_RPATH "")\n'
        '  endif()\nendforeach()\n'
    )
    install_log = log.replace("plugin.so", versioned.name)
    assert install_command(loop, install_log, versioned, alias, Path("/work"))["old_rpath"] == "/work/SRPM/build:"
    missing = loop.replace(' "$ENV{DESTDIR}/usr/lib/plugin.so.3.0.0"', '')
    rejected(lambda: install_command(missing, install_log, versioned, alias, Path("/work")), "RPATH_CHANGE")
    rejected(lambda: install_command(text.splitlines()[0], log, source, install, Path("/work")), "RPATH_CHANGE")
    rejected(lambda: install_command(text, log.replace("DESTDIR", "PREFIX"), source, install, Path("/work")), "install command")
    evidence = {**command, "status": EDIT, "original_runpath": old, "installed_runpath": wanted}
    require_same_edit(evidence, evidence)
    rejected(lambda: require_same_edit(evidence, None), "differs between A and instrumentation")
    rejected(lambda: require_same_edit(evidence, {**evidence, "installed_runpath": "/opt/lib"}),
             "differs between A and instrumentation")

    name = "libdali3-toolkit.so.3"
    filename = name + ".0.0"
    buildroot = Path("/work/BUILD")
    output = "toolkit/build/" + filename
    targets = [{"soname": name, "install_path": "usr/lib/" + name, "installed_variant": "product",
                "variants": [{"name": "product", "output": "*/build/" + filename}]}]
    profile = {"package": "dali3-toolkit", "targets": targets}
    preparatory = {"output": output, "cwd": str((buildroot/output).parent), "actual_argv": ["-o", filename],
                   "soname": name, "selected": True, "variant": "product", "exit": 0,
                   "phase": "build", "output_sha256": "a" * 64}
    final = {**preparatory, "phase": "install", "output_sha256": "b" * 64}
    assert verify_link_targets([final, preparatory], targets, buildroot, {}, {name}) == {name: final}
    rejected(lambda: verify_link_targets([preparatory], targets, buildroot, {}, {name}), "selected target link missing")
    rejected(lambda: verify_link_targets([final, preparatory, final], targets, buildroot, {}, {name}), "duplicate")
    order = Path("/tmp/order")
    ordered = {**final, "actual_argv": final["actual_argv"] + ["--symbol-ordering-file=/tmp/order"]}
    assert verify_link_targets([ordered, preparatory], targets, buildroot, {name: order}, {name}) == {name: ordered}
    wrongly_ordered = {**ordered, "phase": "build"}
    rejected(lambda: verify_link_targets([ordered, wrongly_ordered], targets, buildroot, {name: order}, {name}),
             "outside the selected")

    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        binary_dir = Path("/work/BUILD/toolkit/build")
        (directory/"work/BUILD/toolkit/build").mkdir(parents=True)
        (directory/"work/BUILD/toolkit/build/CMakeCache.txt").write_text(
            f"CMAKE_CACHEFILE_DIR:INTERNAL={binary_dir}\n")
        target = "plugins/CMakeFiles/plugin.dir/entry.cpp.o"
        obj = binary_dir/target
        compile = {"cwd": str(binary_dir/"plugins"),
                   "argv": ["clang", "-o", "CMakeFiles/plugin.dir/entry.cpp.o", "-MT", target]}
        verify_dep_target(directory, target, compile, obj, binary_dir.parent)
        rejected(lambda: verify_dep_target(directory, target.replace("plugins", "foreign"), compile, obj,
                                           binary_dir.parent), "depfile target differs")
        rejected(lambda: verify_dep_target(directory, target, compile, obj, binary_dir/"plugins"),
                 "lacks a unique CMake build directory")
        deps = [directory/("deps-" + str(i)) for i in range(2)]
        for dep in deps:
            dep.write_text(target + ": entry.cpp\n")
        compiled = {**compile, "object": {"path": str(obj), "sha256": "c" * 64}, "instrumented": True}
        first, second = [{**compiled, "depfile": {"path": "/" + p.name, "sha256": sha(p)}} for p in deps]
        records = {}
        bind_compile_record(records, directory, first)
        bind_compile_record(records, directory, second, True)
        assert records == {str(obj): first}
        rejected(lambda: bind_compile_record(records, directory, second), "compiled twice")
        rejected(lambda: bind_compile_record(records, directory, {**second, "instrumented": False}, True), "compiled twice")
        deps[1].write_text("other.o: entry.cpp\n")
        rejected(lambda: bind_compile_record(records, directory, second, True), "worker artifact changed")
        spec = directory/"fixture.spec"
        spec.write_text("%build\nmake\n%install\nmake install\n%post\nldconfig\n")
        stage_spec(spec, profile)
        build, install = spec.read_text().split("%install", 1)
        assert "ORDERFILE_LINK_PHASE=install" not in build
        assert "ORDERFILE_LINK_PHASE=install" in install and "ORDERFILE_LINK_CONFIG=" in install
        assert install.index("make install") < install.index("sha256sum") < install.index("%post")
        receipt = directory/"install-payload.sha256"
        receipt.write_text(f"{'b' * 64}  /rpmbuild/BUILDROOT/test/usr/lib/{name}\n")
        logs = log.replace("plugin.so", filename)
        assert installed_payload_receipt(profile, directory, {name: final}, logs)[name]["sha256"] == "b" * 64
        rejected(lambda: installed_payload_receipt(profile, directory, {name: preparatory}, logs),
                 "installed ELF differs from final install link")
    print("PASS CMake RUNPATH checks and negatives; scoped RPM install relink, order and pre-strip bytes")


if __name__ == "__main__":
    main()
