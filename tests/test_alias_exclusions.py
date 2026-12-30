"""Strict accounting and linked placement of C++ alias representatives."""
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_alias_groups import BUILD, LABEL, NAMES, proof_index
from alias_groups import ALIAS, bind_groups, placement_ranks, token
from exclusion_policy import apply_policy, coverage_gate
from inline_proofs import EXCLUDED
from replay import layout, places


class CombinedAliasPolicyTests(unittest.TestCase):
    def setUp(self):
        self.key = token(NAMES)
        with patch("alias_groups.indexes", return_value=proof_index()):
            self.proofs = bind_groups(BUILD, BUILD, {self.key: NAMES})
        self.positions = {name: {(".text", LABEL, 0x1000, 8)} for name in NAMES}
        self.data = SimpleNamespace(closure=None, alias_exclusions=True, training=BUILD, release=BUILD,
                                    non_inline_limit=2)

    def apply(self, rows, proofs=None):
        with (patch("release_validator.archive_inputs", return_value=("", [], {})),
              patch("exclusion_policy.indexes", side_effect=lambda *args: tuple(defaultdict(set) for i in range(4))),
              patch("exclusion_policy.map_ranks", return_value=defaultdict(set, self.positions)),
              patch("exclusion_policy.site_witness", return_value={})):
            return apply_policy(self.data, rows, proofs or {}, self.proofs)

    def test_one_alias_group_is_one_identity_and_one_rank(self):
        order, policy = self.apply([(self.key, self.key, ALIAS, "unit.cc")])
        self.assertEqual((order, policy["observed"], policy["excluded_count"], policy["emitted"]),
                         (["alpha"], 1, 0, 1))
        self.assertEqual(placement_ranks(order, self.proofs, policy), (list(NAMES), {NAMES: LABEL}))

    def test_one_excluded_alias_group_counts_once_and_unknown_blocks(self):
        order, policy = self.apply([(self.key, self.key, "UNPROVEN_ALIAS_GROUP", "unit.cc")])
        self.assertFalse(order)
        self.assertEqual(policy["status"], "BLOCKED")
        self.assertEqual(policy["categories"], {"UNKNOWN": 1})
        self.assertEqual(policy["excluded"][0]["symbols"], list(NAMES))

    def test_duplicate_exclusion_accounting_is_rejected(self):
        row = {"identity": self.key, "classification": "AMBIGUOUS_NAME"}
        with self.assertRaisesRegex(ValueError, "duplicate excluded identity"):
            coverage_gate([row, row], 100)
        with self.assertRaisesRegex(ValueError, "duplicate observed identity"):
            self.apply([(self.key, self.key, ALIAS, "unit.cc")] * 2)

    def test_strict_total_also_counts_inline(self):
        _, policy = self.apply([(self.key, self.key, ALIAS, "unit.cc"), ("inline", "inline", EXCLUDED, "u.cc")],
                               {"inline": {"verdict": EXCLUDED}})
        self.assertEqual(policy["limited_exclusions"], 0)
        self.assertEqual(policy["reason"], "total exclusions exceed 2%")

    def test_group_members_on_distinct_addresses_are_rejected(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "link.map").write_text("fixture")
            row = proof_index()[3][0]
            row.size = 16
            row.symbols[1] = ("beta", 0x1009, 14)
            functions = {"alpha": {(".text", 0x1000, 8)}, "beta": {(".text", 0x1008, 8)}}
            with (patch("replay.functions", return_value=functions),
                  patch("replay.image", return_value=(None, {".text": (0, 1)})),
                  patch("replay.parse_map", return_value={12: row})):
                with self.assertRaisesRegex(ValueError, "proven Map input"):
                    places(root, "fixture.so", NAMES, aliases={NAMES: LABEL})

    def test_group_across_two_physical_inputs_is_rejected(self):
        self.positions["beta"] = {(".text", "other.o:(.text.body)", 0x1000, 8)}
        order, policy = self.apply([(self.key, self.key, ALIAS, "unit.cc")])
        self.assertEqual((order, policy["status"], policy["categories"]), ([], "BLOCKED", {"UNKNOWN": 1}))

    def test_reversed_alias_representative_placement_is_rejected(self):
        groups = {NAMES: LABEL, ("third", "zeta"): "other.o:(.text.body)"}
        ranks = [*NAMES, "third", "zeta"]
        before = [(".text", 0x2000, 8), (".text", 0x1000, 8)]
        after = [(".text", 0x1010, 8), (".text", 0x1000, 8)]
        with (patch("replay.abi", return_value=[]), patch("replay.places", side_effect=[before, after])):
            with self.assertRaisesRegex(ValueError, "actual LLD order"):
                layout(Path("/fixture"), "fixture.so", ranks, "readelf", aliases=groups, alias_placement=True)


if __name__ == "__main__":
    unittest.main()
