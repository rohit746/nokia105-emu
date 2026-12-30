#!/usr/bin/env python3
"""Tests of the SLEIGH specification that tools/teaksleigh.py makes, as far as they go without Ghidra, and
of what tools/dspghidra.py and tools/teak_effects.py do around it. No dump is needed.

usage: .venv/bin/python -I tests/test_teaksleigh.py   (make unit)
"""
import random
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import dspdis  # noqa: E402
import dspghidra  # noqa: E402
import teak  # noqa: E402
import teak_effects  # noqa: E402
import teaksleigh  # noqa: E402

SPECIFICATION = teaksleigh.make()
MACROS = (ROOT / "tools" / "teaklite" / "teaklite.sinc").read_text()
CONSTRUCTORS = [re.fullmatch(r":(\S+) (.*?) is (.*?)(?:; (\w+))? (\[ .*? \] )?{(.*)}", line)
                for line in SPECIFICATION.splitlines() if line.startswith(":")]


def matching(pattern):
    """The first words that a pattern takes, by the fields of single bits in it."""
    test = re.sub(r"\b(\w+)=(\d+)", r"\1==\2", " & ".join(part for part in re.split(r" & (?![^(]*\))", pattern) if re.search(r"\bf\d", part)))
    test = re.sub(r"\bf(\d+)_(\d+)", lambda m: f"(w >> {m[1]} & {(1 << int(m[2])) - 1})", test).replace("==", " == ")
    test = re.sub(r"(\(w[^()]*\) (?:==) \d+|\(w[^()]*\)[<>]\d+)", r"(\1)", test)
    return eval(f"lambda w: {test}")      # noqa: S307: our own specification


class Specification(unittest.TestCase):
    def test_all_constructors_are_read(self):
        self.assertNotIn(None, CONSTRUCTORS)
        self.assertGreater(len(CONSTRUCTORS), 400)

    def test_each_word_has_one_constructor(self):
        """The one of its own row, and those words have none that are no instruction of a TeakLite."""
        found = [None] * 0x10000
        for made in CONSTRUCTORS:
            if made[3].startswith("pushed=1"):       # the same as another, behind a push of a constant
                continue
            takes = matching(made[3])
            for word in filter(takes, range(0x10000)):
                self.assertIsNone(found[word], f"{word:#06x} is taken twice")
                found[word] = made
        for word, row in enumerate(teak.lookup("tl")):
            made = found[word]
            self.assertEqual(made is None, row is None, hex(word))
            if row:
                self.assertEqual(made[1], teak.decode([word, 0], 0, "tl").name, hex(word))
                self.assertEqual(made[4] is not None, bool(row.second), hex(word))

    def test_each_effect_is_defined(self):
        known = set(re.findall(r"^macro (\w+)\(", MACROS, re.M)) | {"sext", "zext", "carry", "undefined_effect", "delayslot", "lzcount"}
        used = {name for made in CONSTRUCTORS for name in re.findall(r"\b([a-z_]\w*)\(", made[6])}
        self.assertEqual(used - known, set())

    def test_nothing_is_left_open(self):
        for made in CONSTRUCTORS:
            self.assertNotRegex(made[0], r"{\w+}|None|{\w:", "a field that nothing filled in")

    def test_effects_that_depend_on_the_register(self):
        def effect(word):
            return next(made[6] for made in CONSTRUCTORS if not made[3].startswith("pushed=1") and matching(made[3])(word))
        self.assertIn("add40(acc_a_8, whole_0)", effect(0x86b8))                # add a0, a0
        self.assertIn("product(v); add40(acc_a_8, v)", effect(0x86ab))          # add p0, a0
        self.assertIn("add(acc_a_8, registerp_low_0)", effect(0x86a0))          # add r0, a0
        self.assertIn("and_short", effect(0xc211))                              # and 0x11, a0
        self.assertIn("get_st0(v); set(v, word_number); set_st0(v)", effect(0x81e8))    # set w, st0
        self.assertIn("exchange5(a1, b1); flags(a1); exchange5(a0, b0); flags(a0);", effect(0x4984))    # both
        self.assertIn("exchange2(cfgi, cfgib); exchange2(r4, r4b);", effect(0x4b83))    # banke cfgi r4
        self.assertIn("shift_right", effect(0x927f))                            # shfi b0, b0, -1
        self.assertIn("if (!cond_0) goto <end>;", effect(0x4581))               # ret eq
        self.assertNotIn("<end>", effect(0x4580))                               # ret

    def test_a_jump_behind_a_push_is_a_call(self):
        jumps = [made for made in CONSTRUCTORS if made[2].endswith('"pc"') and made[1] != "pop"]
        self.assertTrue(jumps)
        for made in jumps:
            self.assertIn("call" if made[3].startswith("pushed=1") else "goto", made[6])


class Effects(unittest.TestCase):
    def test_each_row_says_what_it_rests_on(self):
        for pattern, effect in teaksleigh.effects().items():
            self.assertIn(effect.evidence, teaksleigh.EVIDENCE)
            self.assertEqual(effect.evidence == "missing", effect.text == "undefined_effect();", pattern)
            if effect.evidence == "missing":
                self.assertTrue(effect.note, pattern)

    def test_worked_examples(self):
        """What has to come out is worked out from the state before, so look at one by hand."""
        name, _, line, wanted = next(case for case in teak_effects.worked(random.Random(1), 1) if "call by push" in case[0])
        before, after = line.split(), wanted.split()
        at = teak_effects.FIELDS.index
        self.assertTrue(before[1].startswith("5f40,1006,"))     # push 0x1006
        self.assertEqual(int(after[at("r0")], 16), int(before[2 + at("r0")], 16) + 1)
        self.assertEqual(after[at("r2")], "1009")
        self.assertEqual(after[len(teak_effects.FIELDS)], "1080")

    def test_assemble(self):
        self.assertEqual(teak_effects.assemble("nop", "brr 0x1000, eq", "rep 0x7"), [0, 0x57e1, 0x0c07])


class Comparison(unittest.TestCase):
    """tools/dspghidra.py on made-up answers of Ghidra."""
    WORDS = [0x5f40, 0x0006, 0x5e0c, 0x0008, 0, 0, 0x4580, 0, 0x4580, 0]    # push 6; mov 8, pc; .. 6: ret; 8: ret
    ANSWER = ["ins\t0\t2\tFALL_THROUGH\t2\t-\t-\tpush 0x6", "ins\t2\t2\tUNCONDITIONAL_CALL\t6\t8\t-\tmov 0x8,pc",
              "ins\t6\t1\tTERMINATOR\t-\t-\t-\tret ", "ins\t8\t1\tTERMINATOR\t-\t-\t-\tret ", "count\tinvalid\t0"]

    def compare(self, old="", new=""):
        code = dspdis.Code(self.WORDS, (0,), "tl")
        return dspghidra.compare(code, [line.replace(old, new) if old else line for line in self.ANSWER])

    def test_the_same(self):
        counts, wrong = self.compare()
        self.assertEqual(wrong, [])
        self.assertEqual((counts["the same"], counts["targets"], counts["pushed"], counts["invalid"]), (4, 1, 1, 0))

    def test_differences(self):
        for old, new, what in (("push 0x6", "push 0x7", "text"), ("CALL\t6\t8", "CALL\t6\t9", "targets"), ("CALL\t6", "CALL\t4", "next"),
                               ("UNCONDITIONAL_CALL", "UNCONDITIONAL_JUMP", "call"), ("8\t1\tTERMINATOR", "8\t2\tTERMINATOR", "length"),
                               ("-\t-\t-\tret", "-\t-\trepeated\tret", "repeat")):
            with self.subTest(what=what):
                self.assertIn(what, self.compare(old, new)[1][0])
        self.assertIn("only tools/dspdis.py", self.compare("ins\t8", "count\t8")[1][0])
        self.assertIn("only Ghidra", self.compare("ins\t8", "ins\t9")[1][0])

    def test_plain(self):
        self.assertEqual(dspghidra.plain("mov 0x0012, [r7-0x10]"), "mov 0x12,[r7-16]")

    def test_settings(self):
        """Never a place in Ghidra's own folder; outside of the home folder Ghidra puts the user's name before."""
        inside, outside = dspghidra.extensions(Path.home() / "x"), dspghidra.extensions(Path("/x"))
        self.assertEqual(inside.parts[-3:], ("ghidra", "ghidra_12.1.4_PUBLIC", "Extensions"))
        self.assertTrue(outside.parts[-3].endswith("-ghidra"))


if __name__ == "__main__":
    unittest.main()
