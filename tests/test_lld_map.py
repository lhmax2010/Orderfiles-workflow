from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "workflow/vendor/validator"))
from layout import parse_map

HEADER = "     VMA      LMA     Size Align Out     In      Symbol"
ASSERT_VECTORS = "ffff0020 c2400060        0     1 "
ASSERT_TEXT = "c2862c90 c2862c90        0     1 "


class LldMapTests(unittest.TestCase):
    def test_real_format_blank_asserts_produce_no_sections(self):
        result = parse_map("\n".join((HEADER, ASSERT_VECTORS, ASSERT_TEXT)))
        self.assertEqual(result, {})

    def test_asserts_clear_the_input_section_without_renumbering_rows(self):
        rows = (
            HEADER,
            "c2862c80 c2862c80       40     4 .text",
            "c2862c80 c2862c80       10     4         first.o:(.text.first)",
            "c2862c80 c2862c80        0     1                 first",
            ASSERT_TEXT,
            "c2862c90 c2862c90        0     1                 orphan_after_outer",
            "c2862c90 c2862c90       10     4         second.o:(.text.second)",
            "c2862c90 c2862c90        0     1                 second",
            "c2862ca0 c2862ca0        0     1" + " " * 9,
            "c2862ca0 c2862ca0        0     1                 orphan_after_inner",
            "c2862ca0 c2862ca0       10     4         third.o:(.text.third)",
            "c2862ca0 c2862ca0        0     1                 third",
        )
        result = parse_map("\n".join(rows))
        self.assertEqual(list(result), [3, 7, 11])
        self.assertEqual([section.row for section in result.values()], [3, 7, 11])
        self.assertEqual([section.output_row for section in result.values()], [2, 2, 2])
        self.assertEqual([section.symbols for section in result.values()],
                         [[("first", 0xc2862c80, 4)], [("second", 0xc2862c90, 8)],
                          [("third", 0xc2862ca0, 12)]])

    def test_label_free_rows_with_nonzero_size_are_rejected(self):
        for size in ("1", "a"):
            with self.subTest(size=size):
                with self.assertRaisesRegex(ValueError, "Unsupported LLD map row 3$"):
                    parse_map("\n".join((HEADER, ASSERT_TEXT, f"c2862ca0 c2862ca0 {size} 1 ")))

    def test_label_free_rows_with_invalid_alignment_or_format_are_rejected(self):
        for invalid in (
            "c2862c90 c2862c90 0 0 ",
            "c2862c90 c2862c90 0 2 ",
            "c2862c90 c2862c90 0 -1 ",
            "c2862c90 c2862c90 0 01 ",
            "c2862c90 c2862c90 0 x ",
            "bogus c2862c90 0 1 ",
            "c2862c90 c2862c90 1 ",
            "c2862c90 c2862c90 0 1",
            "c2862c90 c2862c90 0 1  ",
        ):
            with self.subTest(row=invalid):
                with self.assertRaisesRegex(ValueError, "Unsupported LLD map row 3$"):
                    parse_map("\n".join((HEADER, ASSERT_TEXT, invalid)))
