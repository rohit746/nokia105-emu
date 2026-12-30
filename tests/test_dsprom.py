#!/usr/bin/env python3
"""Tests of the assembler and the core for our own DSP programs (tools/teakrun.py) and of the way to read
the DSP's ROM (tools/dsprom.py, tools/romcopy/), on a chip with a made-up ROM. They need no dump and no
phone; what runs on the ARM needs a clang that knows it, and is left out without one.

usage: .venv/bin/python -I tests/test_dsprom.py   (make unit)
"""
import functools
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import dspdis  # noqa: E402
import dsprom  # noqa: E402
import teak  # noqa: E402
import teakrun  # noqa: E402
from dsprom import Chip, Range  # noqa: E402

SOME = (Range(False, 0, 0, 0, 0x90), Range(False, 3, 0, 0xfd80, 0x280), Range(True, 0, 0x6000, 0x4000, 5))


class Assembler(unittest.TestCase):
    def test_every_instruction(self):
        """What it makes of the disassembler's text is that instruction again, but for forms that mean the same."""
        for word, row in enumerate(teak.lookup("tl")):
            if row and word % 7 == 0 and row.name != "callr" and row.second != "r7imm16":       # a seventh of them, for the time it takes
                near = [0] * 0x40 + [word, 0xbeef]      # with room for a jump back
                text = teak.decode(near, 0x40, "tl").text
                near[0x40:] = teakrun.encode(text, 0x40) + [0]
                self.assertEqual(teakrun.plain(teak.decode(near, 0x40, "tl").text), teakrun.plain(text))

    def test_a_program(self):
        words = teakrun.assemble("""
                br at_go                ; over the data
        org 0x10
        at_go:  ; a label has a line of its own
                nop
        """.replace("at_go:  ;", "at_go:\n ;"))
        self.assertEqual(words, {0: 0x4180, 1: 0x10, 0x10: 0})

    def test_what_is_wrong(self):
        for text in ("mov r9, r1", "br at_nowhere", "at_a:\nat_a:", "nop\norg 0x0\nnop", "brr 0x100", "brr 0x2, maybe",
                     "mov 0x7777777, r0", "bitrev r0"):      # the last is one of a later variant
            with self.subTest(text=text), self.assertRaises(teakrun.Unknown):
                teakrun.assemble(text)


class Machine(unittest.TestCase):
    def run_text(self, text, steps, data=None):
        words = teakrun.assemble(text)
        code = [words.get(at, 0) for at in range(0x100)]
        core = teakrun.Core(code, {} if data is None else data)
        for _ in range(steps):
            core.step()
        return core

    def test_repeats(self):
        """A block runs once more than its count says, and so does what is behind rep."""
        data = dict.fromkeys(range(0x20), 0)
        core = self.run_text("mov 0x10, r1\nmov 0x3, y0\nbkrep y0, at_end\naddv 0x1, [r1]\nmov [r1+], r2\nat_end:\nmov r2, [r1]\n"
                             "rep 0x2\naddv 0x1, r3", 3 + 4 * 3 + 1 + 3, data)
        self.assertEqual([data[at] for at in range(0x10, 0x15)], [1, 2, 3, 4, 4])
        self.assertEqual((core.regs["r3"], core.block, core.pc), (3, None, 0xd))

    def test_numbers(self):
        core = self.run_text("mov 0xffff, a0\nmov 0xffff, r1\naddl r1, a0\ncmp r1, a0", 3)
        self.assertEqual(core.acc["a0"], 0xfffe)            # a sign with mov, none with addl
        core.step()
        self.assertFalse(core.zero)
        self.assertEqual(self.run_text("mov 0x8123, a0\nand 0xfffc, a0", 2).acc["a0"], 0x8120)

    def test_stops_at_what_it_lacks(self):
        for text in ("push r1", "mov p0, a0", "mov [r1-], r2", "clr b0"):
            with self.subTest(text=text), self.assertRaises(teakrun.Unknown):
                self.run_text(text, 1)


class DspSide(unittest.TestCase):
    def test_the_program(self):
        words = dsprom.dsp_program()
        self.assertEqual(len(words), dsprom.UPLOADED)
        self.assertEqual(words[0x5ffe] << 16 | words[0x5fff], sum(words[:0x5ffe]))
        self.assertEqual(words[0x6000:], [0, 0])
        self.assertGreater(len(set(words[0x100:0x5ffe])), 0x5000)      # so that a wrong address shows
        code = dspdis.Code(words, dspdis.VECTORS, "tl")
        self.assertFalse(code.invalid or code.outside or code.computed or code.ends)
        self.assertLess(max(code.found), 0x100)

    def test_answers(self):
        """The words with the bank or page of the question, their sum, and the sum of the sums."""
        words = dsprom.dsp_program()
        for q, (number, total, sums, starts, *copied) in zip(dsprom.QUESTIONS, dsprom.answers()):
            with self.subTest(q=q):
                want = [dsprom.data_word(q.page, at) if q.data else words[at] if at < 0x6000 else dsprom.rom_word(q.bank, at)
                        for at in range(q.start, q.start + q.count)]
                self.assertEqual(copied, want)
                self.assertEqual((total, starts), (sum(want) & 0xffff, 1))
                self.assertEqual(sums, sum(sum(want[:i + 1]) for i in range(len(want))) & 0xffff)

    def test_banks_differ(self):
        words = [dsprom.rom_word(bank, 0x7000) for bank in dsprom.BANKS] + [dsprom.data_word(page, 0x7000) for page in dsprom.PAGES]
        self.assertEqual(len(set(words)), 8)


@functools.cache
def compiled():
    return dsprom.compile_arm()


class ArmSide(unittest.TestCase):
    def setUp(self):
        self.code = compiled()
        if self.code is None:
            self.skipTest("no clang for the ARM")

    def run_it(self, faults=(), ranges=SOME, words=None):
        self.chip = Chip(faults)
        return dsprom.read(dsprom.run(dsprom.pack(self.code, ranges, words), self.chip, dsprom.result_size(ranges)))

    def test_copies(self):
        got = self.run_it()
        self.assertTrue(got.done)
        self.assertEqual(got.words, dsprom.expected(SOME))
        self.assertEqual((got.retries, got.starts, got.copied), (0, 1, sum(r.count for r in SOME)))
        # the DSP got the words that it was to get, and stays in reset
        self.assertEqual(list(self.chip.program), dsprom.dsp_program())
        self.assertTrue(self.chip.held)
        self.assertEqual(self.chip.written, {0x8b000160, 0x8b0001a0, 0x8b0001c0, 0x8b001068, 0x8b002068})
        self.assertEqual(got.before, got.after)

    def test_a_block_that_comes_wrong(self):
        got = self.run_it({"lost"})
        self.assertTrue(got.done)
        self.assertEqual((got.words, got.retries), (dsprom.expected(SOME), 1))

    def test_what_goes_wrong(self):
        for fault, error, stage in (("rom silent", 3, 2), ("deaf", 9, 4), ("restart", 13, 6)):
            with self.subTest(fault=fault):
                got = self.run_it({fault}, SOME * 2)
                self.assertFalse(got.done)
                self.assertEqual((got.error, got.stage), (error, stage))
                self.assertTrue(self.chip.held)

    def test_a_job_that_didnt_arrive(self):
        blob = bytearray(dsprom.pack(self.code, SOME))
        blob[dsprom.JOB - dsprom.LOAD] ^= 1
        chip = Chip()
        self.assertEqual(dsprom.read(dsprom.run(bytes(blob), chip, 0x100)).error, 1)
        self.assertLessEqual(chip.written, {0x8b0001a0, 0x8b0001c0, 0x8b001068})


class Commands(unittest.TestCase):
    def test_no_flash(self):
        """Nothing is written but to the PSRAM and the loader's place, and no command is one that could."""
        first, second = dsprom.commands("reads")
        self.assertEqual({first[i] for i in range(4, len(first)) if first[i] in ("fdl", "write_data", "read_mem")},
                         {"fdl", "write_data", "read_mem"})
        self.assertNotIn("write_data", second)
        for command in (first, second):
            self.assertFalse({"write_word", "write_part", "erase_flash", "erase_part", "repartition"} & set(command))
        for wrong in (["fdl", "x", "0x10000000"], ["write_data", "0x0", "0", "4", "x"], ["write_data", "0x10ffffff", "0", "4", "x"],
                      ["erase_flash", "0x14000000", "4"], ["write_word", "0x14000000", "4"]):
            with self.subTest(wrong=wrong), self.assertRaises(SystemExit):
                dsprom.writes_no_flash(["end_data", "0", *wrong])

    def test_places(self):
        """What is sent ends before the results, and the job fits its table."""
        size = len(dsprom.pack(bytes(0x1000)))
        self.assertLess(dsprom.LOAD + size, dsprom.RESULT)
        self.assertEqual(size % 4, 0)
        self.assertLess(dsprom.RESULT + dsprom.result_size(), dsprom.LOAD + dsprom.PSRAM)
        with self.assertRaises(SystemExit):
            dsprom.pack(bytes(0x1004))


class Banks(unittest.TestCase):
    def test_what_is_chosen(self):
        """The bank that stands in the register when the code leaves, and none where that isn't sure."""
        choose = "mov 0xbf29, r0\nmov [r0], r1\nmov r1, r2\nrst 0x3, r2\nset 0x{0}, r2\nmov r2, [r0]\nrep 0x3\nnop\n"
        words = teakrun.assemble("\n".join([
            choose.format(2), "call 0x9000", "call 0x9001",         # it stays chosen
            "mov r1, [r0]", "call 0x9002",                          # what it was before
            "mov 0xbf29, r0\nmov [r0], r2\nset 0x3, r2\nmov r2, [r0]\ncall 0x9003",
            "mov 0xbf29, r0\nmov [r0], r2\nset 0x1, r2\nmov r2, [r0]\ncall 0x9004",     # bit 1 isn't known
            choose.format(1), "at_in:", "call 0x9005", "brr at_in, eq", "ret"]))         # another way comes in
        code = dspdis.Code([words[at] for at in range(len(words))], (0,), "tl")
        self.assertEqual({code.found[at].target: bank for at, bank in dsprom.banks(code).items()},
                         {0x9000: 2, 0x9001: 2, 0x9002: None, 0x9003: 3, 0x9004: None, 0x9005: None})


class Judge(unittest.TestCase):
    def made(self, words=None, mark=b"DONE", error=0):
        words = dsprom.expected() if words is None else words
        return dsprom.RESULT_HEAD.pack(mark, 6, error, 0, 1, 0, 1, len(words), *[0] * 8) + struct.pack(f"<{len(words)}H", *words)

    def judge(self, first, second, image=None):
        return dsprom.judge(first, second, image, say=lambda text: None)

    def test_reads(self):
        good, words = self.made(), dsprom.expected()
        self.assertEqual(self.judge(good, good), [])
        self.assertIn("differ in 1 words", self.judge(good, self.made([*words[:-1], words[-1] ^ 1]))[0])
        self.assertIn("ROM doesn't answer", self.judge(good, self.made(mark=b"PROM", error=3))[0])
        shifted = self.made([*words[1:0x6000], 0, *words[0x6000:]])
        self.assertIn("doesn't read back", self.judge(shifted, shifted)[0])
        empty = self.made([*words[:0x6000], *[0xffff] * 0xa000, *words[0x10000:]])
        self.assertEqual(self.judge(empty, empty), ["bank 0 is empty, or not to be read as data"])
        with self.assertRaises(SystemExit):
            self.judge(good, b"\0" * 0x1000)

    def test_where_the_program_calls(self):
        """Two reads of noise are the same too, but no code is where the program of the phone calls."""
        text, at = [], 0x1000
        for target in range(0x7000, 0x7000 + 0x40 * 16, 0x40):
            text.append(f"mov 0xbf29, r0\nmov [r0], r2\nset 0x3, r2\nmov r2, [r0]\ncall {target:#x}")
        words = teakrun.assemble("\n".join([*text, "ret"]))
        image = [words.get(at, 0) for at in range(0x6002)]
        noise, words = self.made(), dsprom.expected()
        self.assertEqual(self.judge(noise, noise, image), ["where the firmware's program calls, there is no code"])
        bank = 0x6000 + 3 * 0xa000 + 0x1000
        for at in range(bank, bank + 0x40 * 16, 0x40):
            words[at:at + 4] = [0x5e46, 0x58cd, 0x5e66, 0x4580]
        good = self.made(words)
        self.assertEqual(self.judge(good, good, image), [])


if __name__ == "__main__":
    unittest.main()
