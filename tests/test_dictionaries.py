#!/usr/bin/env python3
"""Tests of the text input's dictionaries (tools/dictionaries.py). They need no
dump: the dictionary here is made up, and so are its words.

usage: .venv/bin/python -I tests/test_dictionaries.py   (make unit)
"""
import contextlib
import dataclasses
import io
import itertools
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import dictionaries  # noqa: E402
import resources  # noqa: E402
from dictionaries import Dictionary, Group, Step, split_number  # noqa: E402
from pictures import FormatError  # noqa: E402

LETTERS = [".,1", "abc2", "def3", "ghi4", "jkl5", "mno6", "pqrs7", "tuv8", "wxyz9", "0"]
STEPS = {"key_sets": (2, 3, 1), "pairs": (3, 1, 2), "group": (2, 3, 0), "place": (1, 2, 1)}
PLAIN = [(0, 1, 2, 3)] * 256
SWAP = 1, 0, 2, 3


def keys_of(text):
    return [(int(c) - 1) % 10 for c in text]


def made_up(**changes):
    """Five blocks that loop. 2 begins with a or b, 5 with l, and 3 leads anywhere back to the start:

    0  2: a, b -> 1        5: l -> the state behind, there 2: la, lb -> 2
    1  2: (a)a, (b)b, (a)c -> 3        8: (b)u, (a)t -> 2
    2  no key
    3  3: behind all of them e, and behind the second d -> 4
    4  every key from 2 to 9: its first letter behind the first word -> 1
    """
    first = [{1: Step([(0, 0), (1, 0)], 1), 4: Step([(2, 0)], None)}, {1: Step([(0, 0), (1, 0)], 2)}]
    second = [{1: Step([(0, 0), (1, 1), (2, 0)], 3), 7: Step([(1, 1), (0, 0)], 2)}]
    fourth = [{2: Step([(1, 0), (0, 1), (1, 1), (1, 2)], 4)}]
    fifth = [{key: Step([(0, 0)], 1) for key in range(1, 9)}]
    values = dict(
        language=0x109, keys=[[(ord(c), ord(c.upper())) for c in key] for key in LETTERS],
        shown=[([ord(c) for c in key], [ord(c) for c in key.upper()]) for key in LETTERS], orders=list(PLAIN),
        blocks=[first, second, [{}], fourth, fifth], near=1, groups=[Group(3, 2), Group(40, 1, True)],
        key_sets=[(1, 4), None, (1,), (1, 7), ()], pairs=[(0, 0), (1, 0), None, (1, 1), (0, 1)], steps=STEPS,
        punctuation={0: ".,", 9: ""}, stop=ord("."), copyright="Copyright nobody", unknown_32=b"\1\2\3\4", unknown_41=0x12345678)
    return Dictionary(**{**values, **changes})


class Numbers(unittest.TestCase):
    def test_lengths(self):
        """Behind 11 numbers of one four come 78 of two, 23 of three and 16 for each more of the third step's."""
        for value, fours in ((0, [0]), (10, [10]), (11, [11, 0]), (88, [15, 13]), (89, [15, 14, 0]), (111, [15, 15, 6]),
                             (112, [15, 15, 7, 0])):
            with self.subTest(value):
                self.assertEqual(split_number(value, (11, 78, 23)), fours)

    def test_there_and_back(self):
        reader = dictionaries.States(b"", 10, [], [None], {"a": (3, 7, 40)}, (), ())
        for value in range(500):
            reader.fours, reader.at = split_number(value, (3, 7, 40)), 0
            self.assertEqual((reader.number("a"), reader.at), (value, len(reader.fours)))

    def test_too_large(self):
        with self.assertRaises(FormatError):
            split_number(1 << 16, (3, 7, 40))


class ADictionary(unittest.TestCase):
    def test_there_and_back(self):
        one = made_up()
        data = one.encode()
        self.assertEqual(Dictionary.decode(data), one)
        self.assertEqual(Dictionary.decode(data).encode(), data)

    def test_the_states(self):
        """The first block by hand. Set 0 of the keys is (2, 5). 2 has the pairs 0 and 1, and with 0 out of the list 1 has
        become 0, and it is the last: 0, 8. Its block is the near one: 1. 5 has a pair that isn't in the table: the
        number 2, last, a word 00 and the letter 2; its state is the next: 0. There is set 2: 2 0. It has the same pairs, and
        leads to group 0, place 0: 2 0. The next block begins with set 3: 2 1."""
        data = made_up().encode()
        tree = int.from_bytes(data[0x57:0x5b], "little") // 2
        self.assertEqual(data[tree:tree + 8].hex(), "0" "08" "1" "a002" "0" "20" "08" "20" "2")

    def test_long_blocks_take_up_places(self):
        """Block 3 comes behind the one that has no key, whose place of 3 it needn't fill: it begins at the next one."""
        data = made_up().encode()
        one = Dictionary.decode(data)
        self.assertEqual([group.count for group in one.groups], [2, 1])
        self.assertEqual(one.blocks[1][0][1].to, 3)
        longer = made_up(groups=[Group(7, 2), Group(40, 1, True)]).encode()
        self.assertEqual(len(longer), len(data) + 2)

    def test_the_last_place_is_filled(self):
        full, short = (made_up(groups=[Group(3, 2), Group(40, 1, filled)]) for filled in (True, False))
        self.assertGreater(len(full.encode()), len(short.encode()))
        self.assertEqual(Dictionary.decode(short.encode()), short)

    def test_kinds_of_characters(self):
        one = made_up(kinds=[(0x964, [(0, 13)]), (0x980, [None, (1, 12)])], punctuation={},
                      orders=[(0, 1, 2, 3)] * 400, language=0x14b)
        self.assertEqual(Dictionary.decode(one.encode()), one)

    def test_more_pairs_than_are_left_out(self):
        """The first 64 pairs leave a list once it has had them; the others keep their number."""
        pairs = [(i % 16, i // 16) for i in range(80)]
        pairs.insert(5, None)
        blocks = [[{1: Step([(0, 0), (15, 3), (15, 4), (0, 4), (1, 0)], 1)}], [{}]]
        one = made_up(blocks=blocks, near=1, groups=[], pairs=pairs, steps={**STEPS, "pairs": (4, 56, 124)})
        self.assertEqual(Dictionary.decode(one.encode()), one)

    def test_no_way_back_to_the_first_block(self):
        """Its place is 0, which says that the next state is right behind."""
        with self.assertRaises(FormatError):
            made_up(blocks=[[{1: Step([(0, 0)], 0)}]], near=0, groups=[]).encode()

    def test_broken(self):
        data = made_up().encode()
        for what, broken in (("cut", data[:-20]), ("no head", data[:40]), ("another kind", data[:0x21] + b"\1" + data[0x22:]),
                             ("no dictionary", b"x" + data[1:]), ("flags", data[:0x22] + b"\x10" + data[0x23:])):
            with self.subTest(what), self.assertRaises(FormatError):
                Dictionary.decode(broken)


class Words(unittest.TestCase):
    def test_words(self):
        one = made_up()
        for keys, words in (("2", ["a", "b"]), ("5", ["l"]), ("52", ["la", "lb"]), ("22", ["aa", "bb", "ac"]), ("28", ["bu", "at"]),
                            ("223", ["aae", "bbd", "bbe", "ace"]), ("3", []), ("283", []), ("", [])):
            with self.subTest(keys):
                self.assertEqual(one.words(keys_of(keys)), words)

    def test_a_loop(self):
        """Behind four keys it is where it was behind the first."""
        self.assertEqual(made_up().words(keys_of("2232" "232" "2")), ["aaeaaeaa"])

    def test_capitals(self):
        self.assertEqual(made_up().words(keys_of("22"), (0,)), ["Aa", "Bb", "Ac"])
        self.assertEqual(made_up().words(keys_of("22"), (0, 1))[2], "AC")

    def test_order_by_the_letter_before(self):
        """Behind the b of the key 2, the key 2 has its first two letters the other way round, and only there."""
        orders = list(PLAIN)
        orders[8 * (4 * 0 + 1) + 0] = SWAP
        one = made_up(orders=orders)
        self.assertEqual(one.words(keys_of("22")), ["aa", "ba", "ac"])
        self.assertEqual(one.words(keys_of("52")), ["la", "lb"])
        self.assertEqual(Dictionary.decode(one.encode()), one)

    def test_words_behind_one_that_is_not_there(self):
        """A list ends for the phone with the first pair behind a word that there isn't."""
        blocks = [[{1: Step([(0, 0)], 0)}]]
        self.assertEqual(made_up(blocks=blocks).words(keys_of("22")), ["aa"])
        blocks[0][0][1] = Step([(0, 0), (1, 1), (2, 0)], 0)
        self.assertEqual(made_up(blocks=blocks).words(keys_of("2")), ["a", "b", "c"])
        blocks[0].append({1: Step([(0, 0), (1, 3), (2, 0)], 0)})
        blocks[0][0][1] = dataclasses.replace(blocks[0][0][1], to=None)
        self.assertEqual(made_up(blocks=blocks).words(keys_of("22")), ["aa"])

    def test_counts(self):
        """2 5; 22 28 52; 223: as many as test_words has."""
        one = made_up()
        self.assertEqual(one.counts(3), [(2, 3), (3, 7), (1, 4)])
        rows = [one.words(keys_of("".join(row))) for row in itertools.product("1234567890", repeat=5)]
        self.assertEqual(one.counts(5)[4], (sum(map(bool, rows)), sum(map(len, rows))))


class InTheImage(unittest.TestCase):
    def test_check(self):
        """It says how much is in each dictionary, and stops at one that comes out otherwise."""
        def said(data):
            module = SimpleNamespace(others=[SimpleNamespace(data=data)])
            with contextlib.redirect_stdout(io.StringIO()) as out:
                resources.check_dictionaries(SimpleNamespace(modules=[module]))
            return out.getvalue()
        data = made_up().encode()
        self.assertIn("entries 1 to 1: English, 6 states, 3, 7, 4, ", said(data))
        self.assertNotIn("refuses", said(data))
        self.assertIn("refuses its mark 0x1234", said(made_up(mark=0x1234).encode()))
        with mock.patch.object(Dictionary, "encode", return_value=b""), self.assertRaises(SystemExit):
            said(data)

    def test_extract(self):
        with tempfile.TemporaryDirectory() as folder:
            resources.write_words(made_up(), Path(folder) / "words.csv")
            lines = (Path(folder) / "words.csv").read_text().splitlines()
        self.assertEqual(lines[:6], ["keys,words", "2,a,b", "5,l", "22,aa,bb,ac", "28,bu,at", "52,la,lb"])
        self.assertEqual(len(lines) - 1, sum(rows for rows, _ in made_up().counts(resources.WORDS_FOR)))


class Parts(unittest.TestCase):
    def test_cut_and_put_together(self):
        data = made_up().encode()
        long = data + bytes(2 * dictionaries.PART)
        entries = [SimpleNamespace(data=part) for part in (b"\0", *dictionaries.cut(data), b"\0", *dictionaries.cut(long), b"\0")]
        self.assertEqual([len(entry.data) for entry in entries], [1, len(data), 1, 0x3c00, 0x3c00, len(data), 1])
        self.assertEqual(dictionaries.parts(entries), [(2, 1, data), (4, 3, long)])

    def test_what_is_no_part(self):
        """Neither an entry that no dictionary comes before nor one behind a part that isn't full."""
        data = made_up().encode()
        entries = [SimpleNamespace(data=part) for part in (b"xx", data, b"xx")]
        self.assertEqual(dictionaries.parts(entries), [(2, 1, data)])


if __name__ == "__main__":
    unittest.main()
