#!/usr/bin/env python3
"""Tests of the instruction table of the Teak family (tools/teak.py), of what follows a program's
code (tools/dspdis.py), and of the comparison with teakra (tools/teakra_check.py), on made-up
programs. They need no dump; make dspcode looks at the DSP's own program.

usage: .venv/bin/python -I tests/test_dspdis.py   (make unit)
"""
import collections
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import dspdis  # noqa: E402
import teak  # noqa: E402
import teakra_check  # noqa: E402

NOP, TRAP, RET, RET_EQ, RETD = 0x0000, 0x0020, 0x4580, 0x4581, 0xd780
BR, BR_EQ, CALL = 0x4180, 0x4181, 0x41c0        # each with the address behind it
PUSH, PUSH_R7, MOV_SP_R7 = 0x5f40, 0x5e46, 0x58cd
MOV_R0_PC, MOV_PC = 0x5980, 0x5e0c              # the second takes a constant
MOV_R1_R0, UNDEFINED = 0x5801, 0x0021


def program(size=0x40, **parts):
    """Words with those of a part at each place, as at10=[...], and 0 elsewhere."""
    words = [NOP] * size
    for place, values in parts.items():
        at = int(place.removeprefix("at"), 16)
        words[at:at + len(values)] = values
    return words


def follow(words, *starts, variant="tl"):
    return dspdis.Code(words, starts or (0,), variant)


class Table(unittest.TestCase):
    def test_instructions(self):
        for words, text in {
                (NOP,): "nop", (0xa6f1,): "add [page:0xf1], a0", (0x8d9d,): "cmp [r5+s], a1", (0x94ab,): "addl p0h, a0",
                (0x86ab,): "add p0, a0", (0x81c0, 0xbeef): "or 0xbeef, a1", (0x467f,): "add [r7-1], a0",
                (0xe533, 0x0f0f): "chng 0xf0f, [page:0x33]", (0x9f1d,): "tstb a1h, 0xf", (0x9e3d,): "tstb [r5+s], 0xe",
                (0xda2d,): "mac [r5+], [r1+], a1", (0xd17a,): "mpysu [r4+s], [r2+s]", (0x672f,): "shl a0, iu1",
                (0x927f,): "shfi b0, b0, -1", (0x4083,): "movsi r0, b0, +3", (0x5bde,): "mov lc, lc", (0x5bfe,): "mov lc, sv",
                (0xd4bc, 0x4321): "mov a0l, [0x4321]", (0xd59c, 0xffff): "mov a1l, [r7-1]",
                (0x4986,): "swap a0>b0>a1", (0x4b8b,): "banke cfgi r4 r0", (0x0c10,): "rep 0x10",
                (0x5d1a, 0x0123): "bkrep a0l, 0x0123", (0x45d8,): "reti context, c", (0x0043,): "movp [code:a0l], r3"}.items():
            with self.subTest(text=text):
                self.assertEqual(teak.decode(words, 0, "tl").text, text)

    def test_undefined(self):
        # nothing there, a reserved swap, and a product without an accumulator that has the bit for one
        for word in (UNDEFINED, 0x498e, 0x8800, 0xe800, 0xbb00):
            self.assertIsNone(teak.decode([word, 0], 0, "teak"))
        self.assertIsNone(teak.decode([BR], 0, "tl"), "the second word is missing")

    def test_what_the_variants_have(self):
        for word, sets in {0x5e41: ("tl", "tl", "tl"), 0xd38b: (None, "ext", "ext"), 0xd782: (None, None, "dual"),
                           0x8086: (None, "tl", "tl"),      # [r6]
                           0x4190: (None, "tl", "tl"),      # an address above 64K
                           0x4b90: (None, "tl", "tl"),      # banke r7
                           0x1b01: ("old", "ext", "ext"), 0x9018: ("old", "ext", "ext"),
                           0x5818: ("old", None, "dual"), 0x5a18: ("old", None, None)}.items():
            found = [teak.decode([word, 0], 0, variant) for variant in teak.VARIANTS]
            self.assertEqual(tuple(ins and ins.row.set for ins in found), sets, hex(word))

    def test_one_text_for_each_word(self):
        """Every bit that isn't marked as unused shows, and no two instructions look the same."""
        words = collections.defaultdict(set)
        for word, row in enumerate(teak.lookup("teak")):
            if row:
                words[teak.decode([word, 0x1234], 0).text].add(word & ~row.unused)
        # but for these moves, which the family has twice
        self.assertEqual({text: found for text, found in words.items() if len(found) > 1},
                         {"mov a0, b0": {0x5ed8, 0xda90}, "mov a0, b1": {0x5ef8, 0xdab0}, "mov a1, b0": {0x5ed9, 0xde90},
                          "mov a1, b1": {0x5ef9, 0xdeb0}, "mov p0h, r6": {0x5f6b, 0xd3c2}})

    def test_targets(self):
        for words, target, flow in (([BR, 0x1234], 0x1234, "jump"), ([0x41d0, 0x1234], 0x1234 | 1 << 16, "call"),
                                    ([0x57f0], 0, "jump"), ([0x1010], 2, "call"), ([0x5000 | 63 << 4], 64, "jump"),
                                    ([0x5c03, 0x0020], 0x20, "block"), ([MOV_PC, 0x0030], 0x30, "jump"),
                                    ([MOV_R0_PC], None, "jump"), ([0x5e6c], None, "jump"), ([0xd480], None, "call"),
                                    ([RET], None, "return"), ([0x5e00, 0x0030], None, ""), ([0x5803], None, "")):
            ins = teak.decode(words, 0)
            self.assertEqual((ins.target, ins.flow), (target, flow), ins.text)
        self.assertEqual(teak.decode([NOP, 0x57e2], 1, "tl").text, "brr 0x0000, neq")

    def test_a_table_that_is_wrong(self):
        good = {"set": "tl", "pattern": "0000 0000 aaaa bbbb", "second": "", "fields": "a:u4 b:u4", "except": "",
                "name": "x", "operands": "{a}, {b}", "flow": ""}
        self.assertEqual(teak.parse(good).mask, 0xff00)
        for change in ({"pattern": "0000 0000 aaaa bbb"}, {"pattern": "0000 a000 0aaa bbbb"}, {"set": "tl3"},
                       {"fields": "a:u4 b:u5"}, {"fields": "a:u4 b:u4 c:u4"}, {"operands": "{w}"}, {"second": "u8"},
                       {"flow": "somewhere"}, {"flow": "pc=q"}):
            with self.assertRaises(teak.FormatError, msg=change):
                teak.parse({**good, **change})


class Following(unittest.TestCase):
    def test_jumps(self):
        code = follow(program(at0=[BR_EQ, 0x10, MOV_R1_R0, 0x57f0], at10=[BR, 0x10]))
        self.assertEqual(sorted(code.found), [0, 2, 3, 0x10])
        self.assertEqual((code.invalid, code.overlaps, code.behind), (set(), set(), {4, 0x12}))

    def test_a_call_that_returns(self):
        code = follow(program(at0=[CALL, 0x10, BR, 0x0], at10=[CALL, 0x20, RET], at20=[RET_EQ, RET]))
        self.assertEqual(sorted(code.found), [0, 2, 0x10, 0x12, 0x20, 0x21])

    def test_a_call_that_does_not(self):
        code = follow(program(at0=[CALL, 0x10, UNDEFINED], at10=[BR, 0x10]))
        self.assertEqual((sorted(code.found), code.invalid), ([0, 0x10], set()))
        # two functions that only call each other don't return either
        code = follow(program(at0=[CALL, 0x10, UNDEFINED], at10=[CALL, 0x20, RET], at20=[CALL, 0x10, RET]))
        self.assertEqual((sorted(code.found), code.invalid), ([0, 0x10, 0x20], set()))

    def test_a_function_that_ends_in_the_tail_of_another(self):
        code = follow(program(at0=[CALL, 0x10, CALL, 0x20, RET], at10=[MOV_R1_R0, RET], at20=[BR, 0x11]))
        self.assertIn(4, code.found)

    def test_an_address_to_return_to(self):
        code = follow(program(at0=[PUSH, 0x8, MOV_R0_PC, UNDEFINED], at8=[PUSH, 0x18, MOV_PC, 0x20], at18=[BR, 0x18],
                              at20=[RET]))
        self.assertEqual(sorted(code.found), [0, 2, 8, 0xa, 0x18, 0x20])
        self.assertEqual((code.computed, code.pushed, code.invalid), ({2}, {2, 0xa}, set()))
        self.assertIn((0xa, "call"), code.sources[0x20])

    def test_a_delayed_return(self):
        code = follow(program(at0=[RETD, 0x5e00, 0x1234, UNDEFINED]))
        self.assertEqual((sorted(code.found), code.behind), ([0, 1], {3}))

    def test_what_is_no_code(self):
        words = program(8, at0=[BR_EQ, 0x4, BR_EQ, 0x100, 0x5e00, UNDEFINED, BR, 0x5])
        code = follow(words)
        self.assertEqual((code.invalid, set(code.outside)), ({5}, {0x100}))
        self.assertEqual(follow([NOP, NOP]).ends, {2})
        self.assertEqual(follow([NOP, BR]).ends, {1})
        code = follow(program(at0=[BR_EQ, 0x3, 0x5e00, MOV_R1_R0, RET]))
        self.assertEqual(code.overlaps, {3})

    def test_blocks(self):
        words = program(at0=[0x5c03, 0x4, MOV_R1_R0, 0x5e00, 0x1234, RET])
        code = follow(words)
        self.assertEqual((code.blocks, code.cut_blocks), ({0: 4}, set()))
        words[1] = 3
        self.assertEqual(follow(words).cut_blocks, {0})

    def test_the_functions_that_nothing_calls(self):
        code = follow(program(at0=[RET], at8=[MOV_R1_R0, RET], at10=[UNDEFINED]))
        self.assertEqual(sorted(code.found), [0])
        code.fill()
        self.assertEqual((sorted(code.found), code.invalid, code.filled), ([0, 8, 9], {0x10}, 2))

    def test_frames(self):
        words = program(at0=[PUSH_R7, MOV_SP_R7, 0xd882, 0xd8ff, 0x5e66, RET])    # [r7+2] and [r7-1]
        self.assertEqual(dspdis.frames(follow(words)), {2: 1})

    def test_the_control(self):
        words = list(range(100))
        self.assertEqual(sorted(dspdis.shuffled(words, 1)), words)
        self.assertNotEqual(dspdis.shuffled(words, 1), dspdis.shuffled(words, 2))
        self.assertEqual(dspdis.swapped([0x1234, 0x00ff]), [0x3412, 0xff00])
        self.assertEqual(dspdis.sweep([BR, 5, UNDEFINED, NOP], "tl"), (2, 1))


class Listing(unittest.TestCase):
    WORDS = program(0x30, at0=[BR_EQ, 0x10, CALL, 0x1234, RET], at8=[0xabcd, 0xef01], at10=[CALL, 0x20, RET], at20=[RET])

    def test_every_word_once(self):
        found = []
        for line in dspdis.listing(follow(self.WORDS)):
            if line[:1] != "\n":
                at, rest = line[:4], line[4:].split(";")[0].replace(".word", "")
                self.assertEqual(int(at, 16), len(found))
                raw = rest if ".word" in line else rest[:11]
                found += [int(word, 16) for word in raw.split()]
        self.assertEqual(found, self.WORDS)

    def test_names(self):
        text = "\n".join(dspdis.listing(follow(self.WORDS)))
        self.assertIn("vector_00:", text)
        self.assertIn("loc_0010:    ; from 0000", text)
        self.assertIn("call sub_0020", text)
        self.assertIn("call 0x1234    ; outside the image", text)

    def test_targets(self):
        rows = [tuple(row.values()) for row in dspdis.targets(follow(self.WORDS))]
        self.assertEqual(rows, [("0x0000", "jump", "0x0010", "yes"), ("0x0002", "call", "0x1234", "no"),
                                ("0x0010", "call", "0x0020", "yes")])


class Teakra(unittest.TestCase):
    """Lines in the form that tools/teakra_dump.cpp writes."""

    def test_the_same(self):
        lines = {0x0000: "1\tnop", 0x4581: "1\tret|eq", 0x4180: f"2\tbr|{0x1234:#010x}|always", 0x57e2: "1\tbrr|0xfffe|neq",
                 0x927f: "1\tshfi|b0|b0|-0x0001", 0x4986: "1\tswap|a0->b0->a1", 0x5814: "1\tmov|[ERROR]36|r0",
                 0x8000: "2\tmpy|[r0]|0x1234|a0", 0x4e02: "1\tsub|[r7+0x0002s7]|a0", 0x0021: "1\t[ERROR]",
                 0x80d1: "1\tmov|a0h|b0h|[arrn0+ars0]|x0<->x1|svr+p0-p1|a0|mpysxsy|mpysxsy"}
        counts, _ = teakra_check.compare(f"{word:x}\t{line}\n" for word, line in lines.items())
        self.assertEqual(counts, {"the same": len(lines) - 1, "undefined in both": 1})

    def test_a_difference(self):
        for line, what in (("4581\t1\tret|neq", "text"), (f"4180\t1\tbr|{0x1234:#010x}|always", "length"),
                           ("0021\t1\ttrap", "undefined in one"), ("0000\t1\t[ERROR]", "undefined in one")):
            counts, examples = teakra_check.compare([line])
            self.assertEqual(counts, {f"DIFFERENT: {what}": 1}, line)
            self.assertEqual(sum(examples.values(), []), [int(line[:4], 16)])

    def test_an_image(self):
        counts, _ = teakra_check.compare([f"0\t2\tbr|{7:#010x}|always", "1\t1\t[ERROR]"], [BR, 7])
        self.assertEqual(counts["the same"], 1)


if __name__ == "__main__":
    unittest.main()
