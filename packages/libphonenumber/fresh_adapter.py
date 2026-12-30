"""Package adapter prototype. Before staging, require independently admitted GBS inputs."""
from pathlib import Path
import shutil

from .cmake_evidence import absolute, argument, compile_records, link_request
from provenance import artifact, descriptor, need, read, sha

NAME = "libphonenumber"
SONAME = "libphonenumber.so.7"
TARGET = "libphonenumber.so.7.0"
INSTALL_PATH = "/usr/lib/" + SONAME
LINK_POLICY = "explicit-off"
EVIDENCE = "orderfile-libphonenumber"
CXX_FIXTURE = "liborderfile-phone-exception.so"
PHASE = {"kind": "NONE"}
CMAKE_TARGET = "phonenumber-shared"
ROLES = {"baseline", "entry", "temporal"}
EXPECTED = {
    "parse-us": b"PHONE_OK parse-us +16502530000\n",
    "format-global": b"PHONE_OK format-global +442087654321\n",
    "reject-text": b"PHONE_OK reject-text\n",
    "cross-dso-eh": b"PHONE_OK cross-dso-eh 81\n",
    "cross-dso-no-throw": b"PHONE_OK cross-dso-no-throw\n",
    "held-out-ch": b"PHONE_OK held-out-ch +41446681800\n",
}


def stage_source(mode, inputs, lane):
    need(mode in ROLES, "unsupported phone build role")
    receipt = inputs / "libphonenumber-admission.json"
    need(receipt.is_file(), "libphonenumber GBS inputs have not been admitted")
    gate = read(receipt)
    need(gate["schema"] == "phone-stage-inputs-v1" and gate["status"] == "ADMITTED",
         "libphonenumber GBS inputs have not been admitted")
    row = gate["roles"][mode]
    directory = inputs / "libphonenumber-packaging" / mode
    expected = row["inventory"]
    entries = {path.name: path for path in directory.iterdir()}
    need(entries.keys() == expected.keys() and "libphonenumber.spec" in expected,
         "staged package inventory differs")
    for name, path in entries.items():
        need(path.is_file() and not path.is_symlink() and sha(path) == expected[name], "staged package bytes changed")
    stage = lane / "source"
    dest = stage / "packaging"
    dest.mkdir(parents=True)
    for path in entries.values():
        shutil.copy2(path, dest / path.name)
    return stage, dest / "libphonenumber.spec", [("_toolchain", "clang")], (
        "libphonenumber", "orderfile-libphonenumber-evidence")


def source_evidence(ev, worker, mode, qemu, lane):
    """Read the package-local evidence output. Do not infer any linker behavior from its name."""
    receipt = ev / "evidence-contract.json"
    need(receipt.is_file(), "actual libphonenumber GBS packaging evidence is absent")
    model = read(receipt)
    need(model["schema"] == "phone-gbs-role-v1" and model["role"] == mode, "wrong GBS role evidence")
    artifacts = {key: artifact(ev, model["files"][key]) for key in
                 ("compile_db", "driver_link", "linker_capture", "side", "map", "closure")}
    data = read(artifacts["side"])
    source, build = (Path(model[k]) for k in ("guest_source_tree", "guest_build_tree"))
    objects = compile_records(read(artifacts["compile_db"]), source, build, CMAKE_TARGET)
    link_request(artifacts["driver_link"].read_text(), build, build / TARGET)
    actual = read(artifacts["linker_capture"])
    need(actual["role"] == mode and actual["driver_sha256"] == sha(artifacts["driver_link"])
         and actual["closure_sha256"] == sha(artifacts["closure"])
         and actual["map_sha256"] == sha(artifacts["map"])
         and actual["lld_sha256"] == sha(worker / "usr/bin/ld.lld"), "unbound actual LLD, Map or closure")
    argv = actual["argv"]
    need(actual["cwd"] == str(build) and argv and Path(argv[0]).name == "ld.lld"
         and "-shared" in argv and absolute(build, argument(argv, "-o")) == build / TARGET,
         "linker observation does not describe the selected shared output")
    need(data["map"]["sha256"] == actual["map_sha256"] and data["closure"]["sha256"] == actual["closure_sha256"],
         "Common side differs from captured Map or closure")
    consumed = model["direct_cxx_objects"]
    need(len(consumed) == len(set(consumed)) and set(consumed) == set(objects),
         "target compile and observed Release input inventory disagree")
    prefix = build / "CMakeFiles" / (CMAKE_TARGET + ".dir")
    observed_objects = [absolute(build, token).relative_to(build).as_posix()
                        for token in argv if token.endswith(".o") and absolute(build, token).is_relative_to(prefix)]
    need(sorted(consumed) == sorted(observed_objects), "recorded LLD closure names differ from compile evidence")
    tree = (ev / model["local_source_tree"]).resolve(strict=True)
    need(tree.is_relative_to(ev.resolve()), "source evidence leaves role directory")
    retained = [descriptor(receipt), *map(descriptor, artifacts.values())]
    for key in ("elf", "map", "closure"):
        path = artifact(ev, data[key]).resolve(strict=True)
        need(path.is_relative_to(ev.resolve()), "linked evidence must survive worker retirement")
        data[key] = descriptor(path)
    for item in data["objects"]:
        key = item["tu"]["cmake_object"]
        need(key in objects and item["tu"]["id"] == objects[key]["logical_tu"]
             and "original_depfile" in item["tu"], "unbound compiler TU or depfile")
        obj = artifact(ev, item["object"]).resolve(strict=True)
        need(obj.is_relative_to(ev.resolve()), "object evidence must survive worker retirement")
        need(item["tu"]["cwd"] == model["local_source_tree"], "unexpected staged TU working directory")
        item["tu"]["cwd"] = str(tree)
        item["object"] = descriptor(obj)
        for evidence in ("source", "depfile", "original_depfile"):
            if evidence in item["tu"]:
                path = artifact(ev, item["tu"][evidence]).resolve(strict=True)
                need(path.is_relative_to(ev.resolve()), "TU evidence must survive worker retirement")
                item["tu"][evidence] = descriptor(path)
    need(len(data["objects"]) == len(consumed) and {obj["tu"]["cmake_object"] for obj in data["objects"]} == set(consumed),
         "incomplete target ET_REL evidence")
    fixture = ev / "oracle-lib" / CXX_FIXTURE
    staged_fixture = ev.parents[1] / "lib" / CXX_FIXTURE
    need(fixture.is_file() and staged_fixture.is_file() and sha(fixture) == sha(staged_fixture),
         "exception oracle provider differs between replay and training locations")
    need({entry.name for entry in fixture.parent.iterdir()} == {CXX_FIXTURE},
         "oracle-only library directory can shadow the target SONAME")
    retained.append(descriptor(fixture))
    return data, tree, source, retained


def program(output, evidence):
    return evidence / "phone-oracle"


def libraries(baseline):
    return (Path(baseline["program"]["path"]).parent / "oracle-lib",)


def workload_set(assets):
    return [{"scenario": name, "repetitions": 3} for name in ("parse-us", "format-global", "reject-text")]


def validation_workloads(assets):
    return [{"scenario": name, "repetitions": 1}
            for name in ("cross-dso-eh", "cross-dso-no-throw", "held-out-ch")]


def workload(executable, item, folder):
    name = item["scenario"]
    expected = EXPECTED[name]

    def verify():
        output = folder / "stdout"
        need(output.read_bytes() == expected, f"phone oracle differs for {name}")
        return sha(output)

    return [executable, name], verify


def oracle_result(item, digest):
    return {"scenario": item["scenario"], "sha256": digest}
