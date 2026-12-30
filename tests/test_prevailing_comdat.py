"""A COMDAT rank requires complete same-signature and single-owner evidence."""
from pathlib import Path
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "workflow" / name) for name in ("generic", "v1", "v12")]

from comdat import PREVAILING, unique_pair
from build import native_order_log
from exclusion_policy import apply_policy, validate_comdat_placement
from catalog import fallback_differences, publish_orders
from native_link import actual_order_scope
from provenance import descriptor, sha
from replay import unregistered_definitions


NAME = "_Z5rankv"
SECTION = ".text." + NAME
LABEL = f"one.o:({SECTION})"
POS = (".text", LABEL, 0x1000, 8)
A_OWNER = (Path("/"), Path("/one.cc"), ("one.cc", "source hash"),
           "one.o", ".text", 0x1000, 8, LABEL)


def side():
    return ({("one.o", 4, 2, NAME), ("two.o", 8, 2, NAME)}, {(7, 0x1000, 8, 1, 2)}, {A_OWNER},
            {("one.o", 4, SECTION, 0, 8, 1, 2, 8, NAME), ("two.o", 8, SECTION, 0, 8, 1, 2, 8, NAME)})


class PrevailingComdatTests(unittest.TestCase):
    def test_unique_pair_is_ranked_once(self):
        a, b = side(), side()
        data = SimpleNamespace(alias_exclusions=True, comdat_prevailing=True, non_inline_limit=2,
                               closure=None, training={}, release={})

        def index(_, names, *, linkage):
            self.assertEqual(names, {NAME})
            linkage[NAME].update(a[0])
            return {NAME: a[1]}, {NAME: a[3]}, {NAME: a[2]}, ()

        with (patch("release_validator.archive_inputs", return_value=("", [], {})),
              patch("exclusion_policy.indexes", side_effect=index),
              patch("exclusion_policy.map_ranks", return_value={NAME: {POS}}),
              patch("exclusion_policy.site_witness", return_value={})):
            order, policy = apply_policy(data, [(NAME, NAME, "INCLUDED", "one.cc")], {}, {}, unregistered={})
            blocked, failed = apply_policy(data, [(NAME, NAME, "INCLUDED", "one.cc")], {}, {},
                                           unregistered={NAME: ["usr/lib/libstdc++.so"]})
        self.assertEqual(order, [NAME])
        self.assertEqual(policy["status"], "PASS")
        self.assertEqual(policy["observed"], 1)
        self.assertEqual(policy["excluded"], [])
        self.assertEqual(policy["ranked_comdat"][NAME], {"name": NAME, **unique_pair(a, b)})
        self.assertEqual((blocked, failed["status"], failed["categories"]), ([], "BLOCKED", {"AMBIGUOUS_NAME": 1}))
        self.assertEqual(failed["excluded"][0]["other_linker_definitions"], ["usr/lib/libstdc++.so"])

    def test_two_release_live_owners(self):
        a, b = side(), side()
        b[2].add((*A_OWNER[:5], 0x2000, 8, f"two.o:({SECTION})"))
        with self.assertRaisesRegex(ValueError, "live owner"):
            unique_pair(a, b)

    def test_local_and_non_comdat_definitions(self):
        for entry in (("local.o", 9, 0, NAME), ("plain.o", 9, 2, None)):
            a, b = side(), side()
            b[0].add(entry)
            with self.subTest(entry=entry), self.assertRaisesRegex(ValueError, "local or non-COMDAT"):
                unique_pair(a, b)

    def test_signatures_disagree_within_and_between_builds(self):
        other = "_Z6otherv"
        a, b = side(), side()
        b[0].add(("other.o", 9, 2, other))
        with self.assertRaisesRegex(ValueError, "signatures differ"):
            unique_pair(a, b)
        different = ({("one.o", 4, 2, other), ("two.o", 8, 2, other)}, *a[1:])
        with self.assertRaisesRegex(ValueError, "changed between"):
            unique_pair(a, different)

    def test_training_has_no_owner_while_release_has_one(self):
        a, b = side(), side()
        a[2].clear()
        with self.assertRaisesRegex(ValueError, "live owner"):
            unique_pair(a, b)

    def test_native_placement_binds_rank_and_input(self):
        proof = {NAME: {"name": NAME, **unique_pair(side(), side())}}
        candidate = {"elf": Path("/fixture.so")}
        with (patch("exclusion_policy.functions", return_value={NAME: {(".text", 0x1000, 8)}}),
              patch("exclusion_policy.map_ranks", return_value={NAME: {POS}}) as positions):
            self.assertEqual(validate_comdat_placement(candidate, [NAME], proof)[NAME]["input"], LABEL)
            with self.assertRaisesRegex(ValueError, "rank accounting"):
                validate_comdat_placement(candidate, [NAME, NAME], proof)
            positions.return_value = {NAME: {(".text", "two.o:(" + SECTION + ")", 0x1000, 8)}}
            with self.assertRaisesRegex(ValueError, "proven live input"):
                validate_comdat_placement(candidate, [NAME], proof)

    def test_shared_rpm_rejects_sibling_different_from_a(self):
        a = {"selected.so": "A-selected", "sibling.so": "A-sibling"}
        excluded = {"selected.so": "G-selected", "sibling.so": "stock-sibling"}
        self.assertEqual(fallback_differences(excluded, {"selected.so"}, a),
                         {"sibling.so": {"release_sha256": "stock-sibling", "required_A_sha256": "A-sibling"}})
        included = {**excluded, "sibling.so": "A-sibling"}
        self.assertEqual(fallback_differences(included, {"selected.so"}, a), {})

    def test_linked_shared_definition_is_outside_comdat(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            shared = root / "shared.so"
            subprocess.run(["cc", "-shared", "-fPIC", "-x", "c", "-o", shared, "-"],
                           input=f"int {NAME}(void) {{ return 0; }}", text=True, check=True)
            self.assertEqual(unregistered_definitions(root, {"objects": {}}, {NAME}, root/"member.o"),
                             {NAME: {"shared.so"}})

    def test_interleaved_gbs_log_binds_exact_wrapper_command(self):
        order, mapping = "/tmp/lib.so.order", "lib.so.map"
        args = ["-o", "lib.so", "-Map=" + mapping, "--symbol-ordering-file=" + order]
        record = {"linker": {"path": "/usr/bin/ld.lld"}, "actual_argv": args}
        wrapper = "ORDERFILE_LLD " + shlex.join([record["linker"]["path"], *args])
        prefix = "[  212s] clang++ -o lib.so -Wl,-soft-prefix-"
        self.assertEqual(actual_order_scope(native_order_log(prefix + wrapper, {"lib.so": record}),
                                            {"lib.so": (order, mapping)}), {"lib.so": 1})
        for broken in (prefix + "--symbol-ordering-file=outside.order " + wrapper,
                       prefix + wrapper + " --build-id"):
            with self.subTest(broken=broken), self.assertRaisesRegex(ValueError, "wrapper log differs"):
                native_order_log(broken, {"lib.so": record})

    def test_publish_adds_only_new_order_hash_and_is_idempotent(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / ".order"
            root.mkdir()
            original = {}
            for i in range(31):
                path = root / f"original-{i}.order"
                path.write_text(f"symbol_{i}\n")
                original[path.name] = sha(path)
            checksum = root / "SHA256SUMS"
            checksum.write_text("".join(f"{digest}  {name}\n" for name, digest in original.items()))
            before = checksum.read_text()
            (root / "SOURCES.tsv").write_text("copy\toriginal\n" + "".join(
                f"{name}\t{root / name}\n" for name in original))
            candidate = Path(tmp) / "release.order"
            candidate.write_text(f"{NAME}\n")
            proof = {"status": "PASS", "sha256": {"lib.so.order": sha(candidate)},
                     **dict.fromkeys(("release", "validation", "report"), descriptor(candidate))}
            for _ in range(2):
                self.assertEqual(publish_orders(root, original, {"lib.so": candidate}, "DALi/G", receipt=proof), 32)
                self.assertEqual(checksum.read_text(), before + f"{sha(candidate)}  DALi/G/lib.so.order\n")
                self.assertEqual(sha(root/"DALi/G/lib.so.order"), sha(candidate))


if __name__ == "__main__":
    unittest.main()
