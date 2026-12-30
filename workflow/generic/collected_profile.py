"""Bind typed single-DSO capture evidence to the common generators."""

from collections import Counter

from capture import observe_profile
from entry_profile import entry_sequences
from identity import functions
from package_inputs import phase_policy
from provenance import artifact, command, need, read, sha
from temporal import traces_from_show


def before_marker(traces, marker):
    if marker is None:
        return traces
    need(all(weight == 1 and names.count(marker) == 1 and names.index(marker) > 0
             for weight, names in traces), "missing or ambiguous actual phase marker")
    return [(weight, names[:names.index(marker)]) for weight, names in traces]


def bind_provider(receipt, expected, build_id):
    need(receipt["provider"] == expected, "capture provider mismatch")
    need(receipt["build_id"] == build_id, "capture Build ID mismatch")


class CollectedProfile:
    """Current Entry or real Temporal capture from an adapter, with recorded process provenance."""

    def __init__(self, root, data, training):
        kinds = {"entry-v1": "g", "temporal-capture-v1": "n"}
        self.kind = data["format"]
        self.collector = kinds[self.kind]
        expected_fields = {"format", "capture", "phase_event", "workloads", "provider"}
        if self.collector == "g":
            expected_fields.add("objdump")
        need(data.keys() == expected_fields, "invalid collected profile fields")
        self.build_id = training.get("runtime_build_id", training["build_id"])
        self.training = training
        self.marker = phase_policy(data["phase_event"])
        need(isinstance(data["provider"], str) and bool(data["provider"]), "missing capture provider")
        if self.marker is not None:
            need(len(functions(training["elf"], {self.marker})[self.marker]) == 1,
                 "marker lacks a unique training definition")
        capture = artifact(root, data["capture"])
        receipt = read(capture)
        bind_provider(receipt, data["provider"], self.build_id)
        need(receipt["mode"] == self.collector and receipt["phase_event"] == data["phase_event"],
             "collector or phase policy differs from capture")
        workloads = {w["scenario"]: w["repetitions"] for w in data["workloads"]}
        need(workloads and len(workloads) == len(data["workloads"]) and all(
             isinstance(k, str) and k and type(v) is int and v > 0 for k, v in workloads.items()),
             "invalid capture workloads")
        records = receipt["records"]
        need(Counter(row["scene"] for row in records) == Counter(workloads)
             and {(r["scene"], r["repeat"]) for r in records} == {
                 (k, i) for k, n in workloads.items() for i in range(1, n + 1)}
             and len({r["pid"] for r in records}) == len(records), "incomplete or reused capture workload")
        self.files = {"capture": capture}
        if "archived_capture" in receipt:
            archive = artifact(capture.parent, receipt["archived_capture"])
            original = read(archive)
            need(original["mode"] == receipt["mode"]
                 and original["records"] == [
                     {k: v for k, v in r.items() if k != "provider"} for r in receipt["records"]
                 ], "adapted capture differs from archived process receipts")
            self.files["archived_capture"] = archive
        if self.collector == "g":
            self.objdump = self.files["objdump"] = artifact(root, data["objdump"])
        elf_sha = sha(training.get("runtime_elf", training["elf"]))
        self.paths = []
        for i, row in enumerate(records):
            bind_provider(row, data["provider"], self.build_id)
            need(row["elf_sha256"] == elf_sha and type(row["pid"]) is int and row["pid"] > 0,
                 "capture process or ELF identity mismatch")
            path = artifact(capture.parent, row["timed_raw"]).resolve()
            need(self.collector == "g" or path.name.endswith(f"-{row['pid']}.profraw"),
                 "raw profile was not bound to its recorded process")
            self.paths.append((path, row))
            self.files[f"raw:{i}"] = path
        need(len({p for p, _ in self.paths}) == len(self.paths), "raw capture reused")

    def native(self, tool, scratch):
        if self.collector == "g":
            traces, report = entry_sequences(self.objdump, self.training, self.paths,
                                              marker_expected=self.marker is not None)
            return None, traces, report
        traces = [observe_profile(tool, p, self.build_id) for p, _ in self.paths]
        before_marker(traces, self.marker)
        out = scratch / "collected.profdata"
        command([tool, "merge", "--num-threads=1",
                 f"--temporal-profile-trace-reservoir-size={len(traces)}",
                 f"--temporal-profile-max-trace-length={max(len(names) for _, names in traces)}",
                 "-o", out, *[p for p, _ in self.paths]])
        need(traces_from_show(command([tool, "show", "--binary-ids", "--temporal-profile-traces", out]).stdout)
             == ([self.build_id], traces), "native merge changed actual trace boundaries")
        return out, traces, {"format": self.kind, "drop_status": "NOT_EXPOSED_BY_TEMPORAL",
                             "profile_sha256": sha(out)}
