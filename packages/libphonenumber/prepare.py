"""Prepare isolated libphonenumber source roles from verified packaging inputs."""
import argparse
import json
from pathlib import Path
import re
import shutil
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "workflow/generic"))
from provenance import need, sha

ROLES = ("baseline", "entry", "temporal")
ADDITIONS = ("phone-evidence.cmake", "gbscapture.py", "cmake_evidence.py",
             "phone_oracle.cc", "throw_logger.cc", "throw_logger.h", "entry-recorder.c", "ld.lld")


def exact_replace(spec, anchor, value):
    need(spec.count(anchor) == 1, f"unsupported normal spec anchor: {anchor}")
    return spec.replace(anchor, value)


def derive(original, mode):
    need(mode in ROLES, "unknown research role")
    need(re.search(r"(?m)^Name:\s+libphonenumber\s*$", original) and
         re.search(r"(?m)^Version:\s+7\.0\.6\s*$", original), "wrong package or source version")
    resources = "\n".join(f"Source{100+i}: {name}" for i, name in enumerate(ADDITIONS))
    spec = exact_replace(original, "%description\n", resources + "\n"
        "BuildRequires: python3\nBuildRequires: clang\nBuildRequires: llvm\nBuildRequires: compiler-rt\n%global __strip /bin/true\n\n%description\n")
    spec = exact_replace(spec, "%prep\n", "%package -n orderfile-libphonenumber-evidence\n"
        "Summary: Isolated orderfile research evidence\n"
        "%description -n orderfile-libphonenumber-evidence\n"
        "Captured single-DSO link and functional validation inputs.\n\n%prep\n")
    install = '\nmkdir -p "$PWD/phone-assets"\n'
    install += "".join(f'cp "%{{SOURCE{100+i}}}" "$PWD/phone-assets/{name}"\n'
                       for i, name in enumerate(ADDITIONS))
    install += 'mkdir -p "$PWD/phone-assets/tools"\n'
    install += 'mv "$PWD/phone-assets/ld.lld" "$PWD/phone-assets/tools/ld.lld"\n'
    install += 'chmod 755 "$PWD/phone-assets/tools/ld.lld"\n'
    install += """printf '\ninclude("${CMAKE_BINARY_DIR}/phone-assets/phone-evidence.cmake")\n' >> cpp/CMakeLists.txt
"""
    spec = exact_replace(spec, "%build\n", install + "\n%build\n")
    anchor = "cmake -DCMAKE_SKIP_RPATH=ON -DCMAKE_INSTALL_PREFIX=%{_prefix} -DCMAKE_INSTALL_LIBDIR=%{_libdir} cpp"
    spec = exact_replace(spec, anchor, f"{anchor[:-4]} -DCMAKE_EXPORT_COMPILE_COMMANDS=ON "
        f"-DCMAKE_C_COMPILER=/usr/bin/clang -DCMAKE_CXX_COMPILER=/usr/bin/clang++ "
        f"-DCMAKE_LINK_DEPENDS_USE_LINKER=FALSE -DPHONE_ORDERFILE_MODE={mode} cpp")
    spec = exact_replace(spec, "\n%{__make}\n", "\n"
        'cmake --build . --target phonenumber-shared -- -j1\n'
        '%{__make}\n'
        'cmake --build . --target phone-oracle -- -j1\n'
        f'python3 "$PWD/phone-assets/gbscapture.py" --role {mode} --output "$PWD/phone-evidence"\n')
    return exact_replace(
        spec, "\n%post   -n libphonenumber", """
mkdir -p %{buildroot}%{_datadir}/orderfile-libphonenumber %{buildroot}%{_libdir}
cp -a phone-evidence/. %{buildroot}%{_datadir}/orderfile-libphonenumber/
cp -a liborderfile-phone-exception.so %{buildroot}%{_libdir}/

%files -n orderfile-libphonenumber-evidence
%{_datadir}/orderfile-libphonenumber
%{_libdir}/liborderfile-phone-exception.so

%post   -n libphonenumber""")


def prepare(packaging, assets, hashes=HERE / "libphonenumber-source.sha256"):
    expected = {name: digest for digest, name in (line.split(maxsplit=1)
                for line in hashes.read_text().splitlines())}
    spec = packaging / "libphonenumber.spec"
    for name, digest in expected.items():
        need((packaging/name).is_file() and sha(packaging/name) == digest,
             f"package source/patch bytes differ: {name}")
    result = {}
    added = {name: HERE / "packaging" / name for name in ADDITIONS[:2]}
    added["cmake_evidence.py"] = HERE / "cmake_evidence.py"
    added.update({name: HERE / "oracle" / name for name in ADDITIONS[3:6]})
    added["ld.lld"] = HERE / "packaging/ld.lld"
    added["entry-recorder.c"] = REPO / "packages/ffmpeg/packaging/entry-recorder.c"
    base = assets / "libphonenumber-packaging"
    base.mkdir(parents=True)
    for mode in ROLES:
        folder = base / mode
        folder.mkdir()
        for name in expected:
            if name != spec.name:
                shutil.copy2(packaging / name, folder / name)
        for name, source in added.items():
            shutil.copy2(source, folder / name)
        (folder / spec.name).write_text(derive(spec.read_text(), mode))
        result[mode] = {"inventory": {p.name: sha(p) for p in sorted(folder.iterdir())}}
    (assets / "libphonenumber-admission.json").write_text(json.dumps({
        "schema": "phone-stage-inputs-v1", "status": "ADMITTED",
        "scope": "PACKAGE_SOURCE_STAGING_ONLY", "roles": result}, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packaging", type=Path, required=True)
    parser.add_argument("--assets", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.packaging, args.assets)
