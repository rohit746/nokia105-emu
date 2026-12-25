#!/usr/bin/env python3
"""Tests of the list of the data formats (docs/formats.csv) and of what
tools/formats.py says of it. They need no dump; make formats also looks for the
functions of the firmware that open files.

usage: .venv/bin/python -I tests/test_formats.py   (make unit)
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import formats  # noqa: E402
import records  # noqa: E402
from records import U8, U32, Layout, Many, Raw  # noqa: E402

GOOD = formats.Row("contact", "storage", "item:0x547-0xd16", "a contact", formats.ITEMS, formats.PARSED, "records.of",
                   "test_records.Layouts.test_a_contact", "unknown_8")
READ = formats.Row("head", "flash", "flash:boot_header", "a head", "0x50000000", formats.READ, "flashmap.derive", "", "some")


class List(unittest.TestCase):
    """docs/formats.csv as it is."""

    @classmethod
    def setUpClass(cls):
        cls.rows = formats.load()

    def test_it_holds(self):
        self.assertEqual(list(formats.problems(self.rows)), [])

    def test_the_page_has_its_numbers(self):
        self.assertIn(formats.counts(self.rows), (ROOT / "docs" / "FORMATS.md").read_text())

    def test_what_counts(self):
        rows = [GOOD, READ, *(READ._replace(state=state) for state in (formats.RAW, formats.NONE, formats.STANDARD, formats.NO_FORMAT))]
        self.assertEqual(formats.count(rows), (1, 4))


class Problems(unittest.TestCase):
    def wrong(self, *rows, wanted=None, **more):
        leads = {lead for row in rows for lead in row.leads.split() if not lead.startswith("0x")}
        return "\n".join(formats.problems(rows, leads if wanted is None else wanted, **more))

    def test_nothing_wrong(self):
        self.assertEqual(self.wrong(GOOD, READ), "")

    def test_leads(self):
        self.assertEqual(self.wrong(READ, wanted={"flash:boot_header", "flash:kern"}), "flash:kern is in no row")
        self.assertEqual(self.wrong(READ, wanted=set()), "there is no flash:boot_header")
        self.assertIn("flash:boot_header is in 2 rows", self.wrong(READ, READ._replace(format="other")))
        self.assertIn("nothing leads to it", self.wrong(READ._replace(leads="")))

    def test_functions_that_open_a_file(self):
        file = READ._replace(area="files", leads="0x50000010")
        self.assertEqual(self.wrong(file, opened={0x50000010}), "")
        self.assertEqual(self.wrong(file, opened={0x50000010, 0x50000020}), "0x50000020 opens a file and is in no row")
        self.assertEqual(self.wrong(file, opened=set()), "0x50000010 opens no file")

    def test_a_format_that_counts_has_a_parser_and_a_test(self):
        for change, said in (({"parser": ""}, "no parser"), ({"test": ""}, "no test"),
                             ({"parser": "records.nothing"}, "there is no records.nothing"),
                             ({"parser": "nothing.at_all"}, "there is no nothing"),
                             ({"test": "test_records.Layouts.test_x"}, "there is no test"),
                             ({"state": "good"}, "no state"), ({"code": "somewhere"}, "no function"),
                             ({"what": ""}, "nothing says")):
            with self.subTest(change):
                self.assertIn(said, self.wrong(GOOD._replace(**change)))
        self.assertIn("doesn't say what is missing", self.wrong(READ._replace(open="")))
        self.assertIn("has a parser", self.wrong(READ._replace(state=formats.NONE)))

    def test_the_state_of_a_record_follows_from_its_layout(self):
        self.assertIn("so it is 'parsed'", self.wrong(GOOD._replace(state=formats.RAW)))
        self.assertIn("so it is 'raw'", self.wrong(GOOD._replace(leads="item:0xd9d-0xda1")))
        self.assertIn("the column open lacks unknown_8", self.wrong(GOOD._replace(open="")))
        self.assertIn("so it is 'none'", self.wrong(GOOD._replace(leads="item:0xe")))
        self.assertNotIn("records.py", self.wrong(GOOD._replace(leads="item:0xe", parser="dspimage.Program.decode")))
        self.assertIn("different layouts", self.wrong(GOOD._replace(leads="item:0x547-0xd16 item:0xd49")))


class Known(unittest.TestCase):
    def test_bytes_that_say_what_they_are(self):
        inner = Layout(("a", U8), ("unknown_1", Raw(3)))
        layout = Layout(("b", U32), ("list", Many(inner, 5)), ("unknown_18", inner), ("text", Many(Many(U8, 2), 3)))
        self.assertEqual(formats.known(layout), (4 + 5 + 6, 4 + 20 + 4 + 6))
        self.assertEqual(formats.known(Layout(("unknown_0", Raw(9)))), (0, 9))
        self.assertEqual(formats.known(Layout(("a", U8), ("text", records.Rest()))), (2, 2))
        self.assertEqual(formats.known(Layout(("a", U8), ("unknown_1", records.Rest()))), (1, 2))

    def test_unknown_fields(self):
        self.assertEqual(formats.unknown_fields(records.of(0x547).layout), ["unknown_8"])


if __name__ == "__main__":
    unittest.main()
