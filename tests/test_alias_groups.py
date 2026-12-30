"""Physical section proof and linked-layout tests using synthetic evidence."""

from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "workflow/generic"))
from alias_groups import ALIAS, bind_groups, entity, token
from identity import project
from inline_proofs import exact_unprefixed_origins
from release_validator import canonical_input_object
from replay import link, places


NAMES = ("alpha", "beta")
LABEL = "one.o:(.text.body)"
BUILD = {"objects": {"one.o": {"sha256": "3"*64}}, "build_id": "fixture"}


def proof_index(*, signature=None):
    final = {name: {(8, 0x1000, 8, 1, 2)} for name in NAMES}
    inputs = {name: {("one.o", 12, ".text.body", 0, 8, 1, 2, 8, signature)} for name in NAMES}
    ownership = {name: {(Path("/src"), Path("/src/unit.cc"), ("unit.cc", "2"*64),
                         "one.o", ".text", 0x1000, 8, LABEL)} for name in NAMES}
    rows = (SimpleNamespace(row=12, input=LABEL, output=".text", address=0x1000, size=8,
                            symbols=[(name, 0x1001, 13+i) for i, name in enumerate(NAMES)]),)
    return final, inputs, ownership, rows


class AliasTests(unittest.TestCase):
    def test_whole_same_input_projects_every_spelling_and_counts_one_entity(self):
        key = token(NAMES)
        with patch("alias_groups.indexes", return_value=proof_index()):
            proofs = bind_groups(BUILD, BUILD, {key: NAMES})
        self.assertEqual(proofs[key]["verdict"], ALIAS)
        self.assertEqual(proofs[key]["release"]["input_section_index"], 12)
        with patch("identity.owned_functions", return_value=(defaultdict(set), defaultdict(set))):
            order, rows, coverage = project([key], BUILD, BUILD, alias_groups=proofs)
        self.assertEqual(order, list(NAMES))
        self.assertEqual(rows[0][2], ALIAS)
        self.assertEqual((coverage["selected_identities"], coverage["release_symbol_lines"],
                          coverage["selected_training_union_bytes"]), (1, 2, 8))

    def test_same_address_different_elf_or_object_section_cannot_pass(self):
        for change in ("final", "icf-input"):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "different physical sections"):
                evidence = proof_index()
                if change == "final":
                    evidence[0]["beta"] = {(9, 0x1000, 8, 1, 2)}
                else:
                    evidence[1]["beta"] = {("one.o", 13, ".text.body", 0, 8, 1, 2, 8, None)}
                entity(BUILD, evidence, NAMES)

    def test_comdat_unique_owner_and_competing_definition(self):
        index = proof_index(signature="body")
        self.assertEqual(entity(BUILD, index, NAMES)["comdat_signature"], "body")
        index[1]["beta"].add(("loser.o", 5, ".text.body", 0, 8, 1, 2, 8, "body"))
        with self.assertRaisesRegex(ValueError, "competing input"):
            entity(BUILD, index, NAMES)

    def test_wrong_release_input_does_not_become_ranked_by_name_fallback(self):
        wrong = proof_index()
        wrong[1]["beta"] = {("one.o", 13, ".text.body", 0, 8, 1, 2, 8, None)}
        key = token(NAMES)
        with patch("alias_groups.indexes", side_effect=[proof_index(), wrong]):
            proofs = bind_groups(BUILD, BUILD, {key: NAMES})
        with patch("identity.owned_functions", return_value=(defaultdict(set), defaultdict(set))):
            order, rows, _ = project([key], BUILD, BUILD, alias_groups=proofs)
        self.assertEqual(order, [])
        self.assertEqual(rows[0][2], "UNPROVEN_ALIAS_GROUP")

    def test_replay_rejects_two_map_rows_and_noncontiguous_alias_ranks(self):
        with TemporaryDirectory() as work:
            p = Path(work)
            (p/"link.map").write_text("fixture")
            first = proof_index()[3][0]
            split = [SimpleNamespace(**{**vars(first), "row": 19, "symbols": [("alpha", 0x1001, 20)]}),
                     SimpleNamespace(**{**vars(first), "symbols": [("beta", 0x1001, 21)]})]
            definitions = {name: {(".text", 0x1000, 8)} for name in NAMES}
            ranks = {NAMES: LABEL}
            with (patch("replay.functions", return_value=definitions),
                  patch("replay.image", return_value=(None, {".text": (0, 1)})),
                  patch("replay.parse_map", return_value={12: first}) as rows):
                self.assertEqual(places(p, "fixture.so", NAMES, aliases=ranks), [(".text", 0x1000, 8)])
                archived = SimpleNamespace(**{**vars(first), "input": "guest/tree/" + LABEL})
                rows.return_value = {12: archived}
                def canonical(value):
                    obj, section = value.rsplit(":(", 1)
                    return canonical_input_object(obj, "/guest/tree", {"guest/tree/one.o"}) + ":(" + section
                self.assertEqual(places(p, "fixture.so", NAMES, aliases=ranks, canonical_alias_input=canonical),
                                 [(".text", 0x1000, 8)])
                archived.input = "guest/tree/other/one.o:(.text.body)"
                with self.assertRaisesRegex(ValueError, "outside frozen closure"):
                    places(p, "fixture.so", NAMES, aliases=ranks, canonical_alias_input=canonical)
                definitions["gamma"] = {(".text", 0x1010, 8)}
                third = SimpleNamespace(row=18, input="other.o:(.text.gamma)", output=".text", address=0x1010,
                                        size=8, symbols=[("gamma", 0x1011, 22)])
                rows.return_value = {12: first, 18: third}
                with self.assertRaisesRegex(ValueError, "contiguous"):
                    places(p, "fixture.so", ("alpha", "gamma", "beta"), aliases=ranks)
                rows.return_value = {row.row: row for row in split}
                with self.assertRaisesRegex(ValueError, "proven Map input"):
                    places(p, "fixture.so", NAMES, aliases=ranks)

    def test_shared_symbol_order_warning_blocks_direct_replay(self):
        with TemporaryDirectory() as work:
            p = Path(work)
            order = p/"order"
            order.write_text("alpha\n")
            result = SimpleNamespace(stdout="", stderr="ld.lld: warning: lib.so: unable to order shared symbol: alpha\n")
            with patch("replay.command", return_value=result), self.assertRaisesRegex(ValueError, "symbol order warning"):
                link("ld.lld", p, p/"candidate", "fixture.so", order)

    def test_unprefixed_exact_training_dwarf_requires_extent_and_same_tu(self):
        training = {"alpha": {(".text", 0x1000, 8)}}
        release = {"alpha": set()}
        _, _, owned, _ = proof_index()
        roots = (Path("/src"), Path("/released"))
        origin = {"tu": "unit.cc", "linkage_evidence": "DWARF_LINKAGE_NAME", "ranges": [(0x1000, 0x1008)]}
        self.assertEqual(exact_unprefixed_origins("alpha", training, release, owned, roots, {"alpha": [origin]}), [origin])
        for wrong in ({"tu": "wrong.cc"}, {"ranges": [(0x1004, 0x1008)]}, {"linkage_evidence": "DWARF_NAME"}):
            self.assertEqual(exact_unprefixed_origins("alpha", training, release, owned, roots,
                                                     {"alpha": [origin | wrong]}), [])


if __name__ == "__main__":
    unittest.main()
