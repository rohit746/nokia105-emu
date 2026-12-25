#!/usr/bin/env python3
"""Tests of the DSP (dsp.py) with a memory of our own in the ARM's place: they
need no dump. tests/test_units.py has it in a whole machine, and make mailbox
runs it with the firmware.

usage: .venv/bin/python -I tests/test_dsp.py   (make unit)
"""
import contextlib
import io
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import dsp  # noqa: E402
import mailbox  # noqa: E402

MS = 4000
FRAME_MS = dsp.FRAME_MS
NO_CHANNELS = (0xffff,) * 4


class Arm:
    """The ARM's side: the machine that the DSP is a part of, and what the
    firmware does with the shared memory."""

    def __init__(self, cells=None):
        self.regs, self.nblocks, self.blocks_per_ms, self.events = {}, 0, MS, []
        self.intc, self.line, self.unmodelled_notes = self, False, []
        self.dsp = dsp.Dsp(self, cells)
        self.writes = self.dsp.registers()[1]
        self.heard = []         # (ms, message, a, b, c, d)
        self.notes = []
        self.dsp.note = lambda what, values: self.notes.append((what, *values))

    # what a machine has

    def schedule(self, delay, function):
        self.events.append((self.nblocks + delay, function))
        self.events.sort(key=lambda e: e[0])

    def set_line(self, line, level):
        assert line == 21
        self.line = bool(level)

    def unmodelled(self, what):
        self.unmodelled_notes.append(what)

    # what the firmware does

    def run(self, ms):
        end = self.nblocks + int(ms * MS)
        with contextlib.redirect_stdout(io.StringIO()):
            while self.events and self.events[0][0] <= end:
                self.nblocks, function = self.events.pop(0)
                function()
                if self.line and self.dsp.mode == "program":
                    self.take_messages()
        self.nblocks = end

    def write(self, address, value):
        self.regs[address] = value
        if address in self.writes:
            self.writes[address](value)

    def put(self, place, value):
        self.dsp.put(place, value)
        word = dsp.SHARED + (place & ~3)
        self.write(word, self.regs[word])

    def get(self, place):
        return self.dsp.get(place)

    def take_messages(self):
        self.write(dsp.INT_CLR, 4)
        while self.get(0x3e2) != self.get(0x3e0):
            at = (self.get(0x3e2) + 1) % 8
            self.heard.append((self.nblocks / MS, *(self.get(0x390 + 10 * at + 2 * i) for i in range(5))))
            self.put(0x3e2, at)

    def reset(self, rom):
        self.dsp.hold(True)
        self.regs[dsp.START] = dsp.START_ROM if rom else 0
        self.dsp.hold(False)

    def send(self, *values):
        at = (self.get(0x38c) + 1) % 8
        for i, value in enumerate((*values, 0, 0, 0, 0)[:5]):
            self.put(0x33c + 10 * at + 2 * i, value)
        self.put(0x38c, at)
        self.write(dsp.INT_CLR, 1)

    def queue(self, first, number=0, count=0, cell=0, channels=NO_CHANNELS, place=0, more=(0xffff,) * 3):
        """One frame, as 0x0402dd52 queues it; its place in the ring."""
        at = (self.get(0x23c) + 1) % 26
        high = number >> 16 << 9
        for i, word in enumerate((first, high, number & 0xffff, count, cell, 0, *channels, place << 10)):
            self.put(22 * at + 2 * i, word)
        for i, word in enumerate(more):
            self.put(0xeea + 6 * at + 2 * i, word)
        self.put(0x23c, at)
        return at

    def said(self):
        return [message[1:] for message in self.heard]

    def noted(self, what):
        return [values for kind, *values in self.notes if kind == what]


class Cell:
    def __init__(self, level=0x3c0, burst=bytes([0x14, 1, 2, 3]), blocks=None):
        self.level, self.burst, self.blocks = level, burst, blocks or {}
        self.asked = []

    def sync(self, number):
        self.asked.append(number)
        return self.burst

    def block(self, kind, number):
        self.asked.append((kind, number))
        return self.blocks.get(kind)


class Upload(unittest.TestCase):
    """What the ROM does (0x0400989a, 0x0400975e, 0x04009644)."""

    def setUp(self):
        self.arm = Arm()

    def piece(self, place, words, last=0):
        """0x04009644."""
        arm = self.arm
        arm.put(4, place)
        arm.put(6, len(words))
        for i, word in enumerate(words):
            arm.put(8 + 2 * i, word)
        arm.put(0, 3)
        self.assertEqual(arm.get(2), 3)
        arm.put(0, 1)
        self.assertEqual(arm.get(2), 1)
        arm.put(0, 1 | last)
        arm.put(0, 1 | last | 4)
        self.assertEqual((arm.get(2), arm.line), (5, False))
        arm.run(2)
        self.assertTrue(arm.line)
        arm.write(dsp.INT_CLR, 4)
        arm.write(dsp.INT_CLR, 8)
        self.assertFalse(arm.line)
        arm.put(0, 1)
        self.assertEqual(arm.get(2), 1)

    def test_nothing_answers_before_the_reset_ends(self):
        self.arm.put(0, 1)
        self.assertEqual(self.arm.get(2), 0)
        self.arm.dsp.hold(True)
        self.assertEqual(self.arm.get(2), 0)
        self.arm.regs[dsp.START] = dsp.START_ROM
        self.arm.dsp.hold(False)
        self.assertEqual(self.arm.get(2), 1)        # it was asked before it ran

    def test_the_program_is_kept(self):
        self.arm.reset(rom=True)
        self.arm.put(0, 1)
        self.piece(0, [0x1234, 0x5678])
        self.piece(2, [0x9abc])
        interrupts = self.arm.dsp.interrupts
        self.arm.put(0, 8)
        self.arm.run(5)
        self.assertEqual((self.arm.dsp.program.hex(), self.arm.dsp.interrupts), ("34127856bc9a", interrupts))
        self.assertEqual(self.arm.dsp.summary(), "dsp: 3 words of its program, 0 commands, 0 messages, 0 frames")

    def test_a_single_piece(self):
        self.arm.reset(rom=True)
        self.arm.put(0, 1)
        self.piece(0, [1], last=8)
        self.assertEqual(len(self.arm.dsp.program), 2)

    def test_a_new_upload_starts_again(self):
        self.arm.reset(rom=True)
        self.piece(0, [1, 2, 3])
        self.arm.reset(rom=False)
        self.assertEqual(len(self.arm.dsp.program), 6)
        self.arm.reset(rom=True)
        self.assertEqual(len(self.arm.dsp.program), 0)

    def test_a_reset_ends_what_was_to_come(self):
        self.arm.reset(rom=False)
        self.arm.send(0, 1)
        self.arm.run(1)
        self.arm.send(1)
        self.arm.queue(0x8200)
        self.arm.run(0.5)
        self.arm.reset(rom=False)
        self.arm.run(20)
        self.assertEqual((self.arm.said(), self.arm.noted("frame")), ([], []))

    def test_the_rom_takes_no_commands_and_the_program_no_pieces(self):
        self.arm.reset(rom=True)
        self.arm.send(0, 1)
        self.arm.run(5)
        self.assertEqual(self.arm.get(0x38e), 0)
        self.arm.reset(rom=False)
        self.arm.put(0, 5)
        self.arm.run(5)
        self.assertEqual((self.arm.get(2), self.arm.dsp.interrupts), (0, 0))


class Program(unittest.TestCase):
    """What the program does for layer 1."""

    def setUp(self):
        self.start()

    def start(self, cells=None):
        self.arm = Arm(cells)
        self.arm.reset(rom=False)

    def frames(self, count=1):
        self.arm.run(count * FRAME_MS + 0.01)

    def awake(self):
        """Begin the frames: the first is due one later."""
        self.arm.send(1)
        self.arm.run(dsp.TAKE_MS)

    def test_a_table_is_taken(self):
        self.arm.send(0, 5, 1)
        self.arm.run(1)
        self.assertEqual((self.arm.get(0x38e), self.arm.said()), (1, []))
        self.arm.run(2)
        self.assertEqual(self.arm.said(), [(0x0f, 1, 1, 1, 0)])
        self.arm.send(0, 2)
        self.arm.run(3)
        self.assertEqual(self.arm.said()[1:], [(0x0f, 2, 1, 1, 0)])

    def test_the_patch_is_kept(self):
        for word in (0x0102, 0x0304):
            self.arm.put(0x6f6, word)
            self.arm.send(0, 0, 1)
            self.arm.run(3)
        self.assertEqual(self.arm.dsp.patch.hex(), "02010403")

    def test_the_rings_go_round(self):
        for _ in range(20):
            self.arm.send(0, 1)
            self.arm.run(3)
        self.assertEqual((len(self.arm.said()), self.arm.get(0x38e), self.arm.get(0x3e0)), (20, 4, 4))

    def test_several_commands_with_one_interrupt(self):
        for _ in range(3):
            self.arm.send(0, 1)
        self.arm.run(3)
        self.assertEqual(len(self.arm.said()), 3)

    def test_the_ring_that_starts_again(self):
        """The ARM sets both numbers to 0 when the ring is full (0x0402dfee)."""
        self.arm.send(0, 1)
        self.arm.run(3)
        self.arm.put(0x38c, 0)
        self.arm.put(0x38e, 0)
        self.arm.send(0, 1)
        self.arm.run(3)
        self.assertEqual((len(self.arm.said()), self.arm.get(0x38e)), (2, 1))

    def test_a_full_ring_loses_what_comes(self):
        self.arm.take_messages = lambda: None
        for _ in range(8):
            self.arm.send(0, 1)
            self.arm.run(3)
        self.assertEqual((self.arm.get(0x3e0), self.arm.get(0x3e2), len(self.arm.noted("message"))), (7, 0, 7))
        self.assertIn("the ring at +0x390 is full", self.arm.dsp.summary())

    def test_an_unknown_command(self):
        out = io.StringIO()
        self.arm.send(0x15, 1, 2, 3, 4)
        self.arm.send(0x115)
        with contextlib.redirect_stdout(out):
            self.arm.dsp.take()
            self.arm.dsp.command(0x15, 1, 2, 3, 4)
        self.arm.run(100)
        self.assertEqual((self.arm.said(), self.arm.dsp.interrupts, self.arm.get(0x38e)), ([], 0, 2))   # taken, and no word
        told = "unknown command 15 (1 2 3 4): it gets no answer"
        self.assertEqual(out.getvalue().splitlines()[0], f"[block 0] dsp: {told}")
        self.assertEqual(out.getvalue().count(told), 1)
        self.assertEqual(self.arm.unmodelled_notes[0], f"the DSP: {told}")
        self.assertIn(told, self.arm.dsp.summary())
        self.assertIn("unknown command 115", self.arm.dsp.summary())

    def test_commands_that_get_no_answer(self):
        for number in dsp.TAKEN:
            self.arm.send(number)
            self.arm.run(5)
        self.assertEqual((self.arm.said(), self.arm.dsp.reported), ([], []))
        for number in dsp.UNANSWERED:
            self.arm.send(number)
            self.arm.run(5)
        self.assertEqual((self.arm.said(), len(self.arm.dsp.reported)), ([], len(dsp.UNANSWERED)))
        self.assertTrue(all("isn't modelled" in what for what in self.arm.dsp.reported))

    def test_frames_and_their_marks(self):
        for first in (0x0000, 0x8200, 0xa000):
            self.arm.queue(first)
        self.arm.run(50)
        self.assertEqual(self.arm.get(0x23e), 0)            # not before the command
        self.awake()
        self.frames()
        self.assertEqual((self.arm.get(0x23e), self.arm.said()), (1, []))
        self.frames(5)
        self.assertEqual((self.arm.get(0x23e), self.arm.said()), (3, [(4, 1, 0, 0, 0), (4, 0x10, 0, 0, 0)]))
        self.assertAlmostEqual(self.arm.heard[1][0] - self.arm.heard[0][0], FRAME_MS, 2)

    def test_frames_keep_their_time(self):
        """A frame that is queued late begins with the DSP's next one, and an
        empty ring costs nothing."""
        self.awake()
        self.arm.run(10.4 * FRAME_MS)
        self.assertEqual(self.arm.events, [])
        begin = self.arm.dsp.origin / MS
        for n in range(1, 4):
            self.arm.queue(0x8200)
            self.frames(2)
            frames = (self.arm.heard[-1][0] - begin) / FRAME_MS
            self.assertAlmostEqual(frames, round(frames), 2)
            self.assertEqual(len(self.arm.heard), n)

    def test_no_time_is_lost_in_a_long_run(self):
        self.awake()
        begin = self.arm.dsp.origin / MS
        self.arm.queue(0x8200)
        for n in range(1, 2001):
            self.arm.run(begin + n * FRAME_MS + 0.01 - self.arm.nblocks / MS)
            self.assertEqual(len(self.arm.heard), n)
            self.arm.queue(0x8200)
        self.assertAlmostEqual(self.arm.heard[-1][0] - begin, 2000 * FRAME_MS, 2)

    def test_a_frame_that_was_taken_back(self):
        self.awake()
        self.arm.queue(0x8200)
        self.arm.put(0x23c, 0)
        self.frames(3)
        self.assertEqual((self.arm.get(0x23e), self.arm.said()), (0, []))
        self.arm.queue(0x8200)
        self.frames()
        self.assertEqual(self.arm.get(0x23e), 1)

    def test_it_stops(self):
        self.awake()
        self.arm.send(2, 0xff)
        self.arm.queue(0x8200)
        self.arm.run(50)
        self.arm.send(0x1b)
        self.arm.run(5)
        self.assertEqual((self.arm.get(0x23e), self.arm.said()), (0, [(0, 0, 0, 0, 0)]))

    def test_the_frames_of_one_sim_cant_end(self):
        self.awake()
        self.arm.send(2, 1)
        self.arm.queue(0x8200)
        self.arm.run(10)
        self.assertEqual(self.arm.get(0x23e), 1)
        self.assertIn("command 02 (1 0 0 0) isn't modelled", self.arm.dsp.summary())

    def test_a_sleep(self):
        self.awake()
        self.arm.queue(1, count=100)
        self.arm.queue(0x8200)
        self.frames()
        self.assertEqual((self.arm.get(0x23e), len(self.arm.events)), (1, 1))
        self.frames(99)
        self.assertEqual(self.arm.get(0x23e), 1)
        self.frames()
        self.assertEqual((self.arm.get(0x23e), self.arm.said()), (2, [(4, 1, 0, 0, 0)]))

    def test_a_sleep_that_is_broken_off(self):
        """The answer counts the frames that have begun, so that the ARM's
        number for the next frame is right (0x0402e6be)."""
        self.awake()
        begin = self.arm.dsp.origin / MS
        place = self.arm.queue(1, count=100)
        self.arm.queue(0x8200)
        self.arm.run(10.5 * FRAME_MS)
        self.arm.put(22 * place, 0)         # the ARM has made an empty frame of it by then
        self.arm.send(0x1f, 3, 0, place)
        self.frames(0.5)
        (when, *said), = self.arm.heard
        self.assertEqual(said, [0x0a, 100, 11, 0, 0])
        self.assertAlmostEqual((when - begin) / FRAME_MS, 11, 2)
        self.arm.put(0x23c, place)          # it drops the others and queues new ones
        self.arm.queue(0x8400)
        self.frames(1.5)
        self.assertEqual(self.arm.said()[1:], [(4, 2, 0, 0, 0)])
        self.assertAlmostEqual((self.arm.heard[1][0] - begin) / FRAME_MS, 12, 2)

    def test_a_sleep_that_hasnt_begun(self):
        self.awake()
        self.arm.queue(0)
        place = self.arm.queue(1, count=0x1ff)
        self.arm.send(0x1f, 3, 1, place)
        self.frames(3)
        self.assertEqual((self.arm.get(0x23e), self.arm.said()), (place, [(0x0a, 0x1ff, 1, 1, 0)]))
        self.arm.queue(0x8200)
        self.frames()
        self.assertEqual(self.arm.said()[1:], [(4, 1, 0, 0, 0)])

    def test_a_sleep_that_was_over(self):
        self.awake()
        place = self.arm.queue(1, count=6)
        self.arm.queue(0)
        self.frames(8)
        self.arm.send(0x1f, 3, 0, place)
        self.arm.run(1)
        self.assertEqual(self.arm.said(), [(0x0a, 6, 6, 0, 0)])

    def test_a_sleep_while_the_frames_stand(self):
        self.arm.queue(1, count=6)
        self.arm.send(0x1f, 3, 1, 1)
        self.arm.run(1)
        self.assertEqual(self.arm.said(), [(0x0a, 6, 0, 1, 0)])

    def test_a_sweep(self):
        self.start({7: Cell(level=0x3c0)})
        self.awake()
        self.arm.queue(0x820b, channels=(0x2806, 0x2807, 0xffff, 0xffff), more=(0x2808, 0xffff, 0xffff))
        self.frames()
        self.assertEqual([[self.arm.get(0x5c0 + 8 * at + 2 * i) for i in range(4)] for at in (1, 2, 3)],
                         [[6, dsp.NOISE, 0, 1], [7, 0x3c0, 0, 1], [8, dsp.NOISE, 0, 1]])
        self.assertEqual((self.arm.get(0x6b0), self.arm.said()), (3, [(5, 0, 0, 0, 0), (4, 1, 0, 0, 0)]))

    def test_a_search_that_finds_nothing(self):
        self.awake()
        self.arm.queue(9, number=0x26, count=13, cell=0xff, channels=(0x7814, *NO_CHANNELS[1:]), place=0x1f)
        self.arm.queue(0x8200)
        self.frames(12)
        self.assertEqual((self.arm.get(0x23e), self.arm.said()), (1, []))
        self.frames()
        self.assertEqual((self.arm.get(0x23e), self.arm.said()), (1, [(8, 0x1f, 0, 0, 0)]))
        self.frames()
        self.assertEqual((self.arm.get(0x23e), self.arm.said()[1:]), (2, [(4, 1, 0, 0, 0)]))

    def test_a_search_that_is_stopped(self):
        self.awake()
        self.arm.queue(9, count=13, channels=(0x14, *NO_CHANNELS[1:]))
        self.frames(3)
        self.arm.send(2, 0xff)
        self.arm.run(1)
        self.arm.send(1)
        self.frames(30)
        self.assertEqual(self.arm.said(), [])

    def test_a_cell_is_found(self):
        cell = Cell()
        self.start({0x14: cell})
        self.awake()
        number = 5 << 16 | 0x26
        self.arm.queue(9, number=number, count=13, cell=0xff, channels=(0x7814, *NO_CHANNELS[1:]), place=0x1f)
        self.frames(14)
        self.assertEqual((cell.asked, self.arm.said()), ([number], [(1, 0, 0, 0, 0)]))
        block = [self.arm.get(0x40c + 72 + 2 * i) for i in range(11)]
        self.assertEqual((self.arm.get(0x5bc), block), (1, [1, 0, 0x26, 0x1f05, 0, 0, 0, 0, 0xff, 0x1401, 0x0203]))

    def test_a_burst_that_is_read_again(self):
        self.start({0x14: Cell(burst=None)})
        self.awake()
        self.arm.queue(0xa, channels=(0x14, *NO_CHANNELS[1:]), place=2)
        self.frames()
        self.assertEqual(self.arm.said(), [(8, 2, 0, 0, 0)])

    def test_a_block(self):
        self.start({0x14: Cell(blocks={7: b"\x55\x06"})})
        self.awake()
        for channel in (0x14, 0x15):
            for n in range(4):
                at = self.arm.queue(2, number=0x50 + n, channels=(channel, *NO_CHANNELS[1:]), place=3)
                self.arm.put(22 * at + 2, 7 << 4 | n)
        self.frames(8)
        self.assertEqual(self.arm.noted("block"), [[7, 0, 0x53, 3], [7, 1, 0x53, 3]])       # by its last burst; the other broken
        self.assertEqual((self.arm.get(0x40c + 72 + 18), self.arm.said()), (0x5506, [(1, 0, 0, 0, 0)] * 2))

    def test_other_frames_go_by(self):
        self.awake()
        for first in (0x8206, 0x821e):
            self.arm.queue(first)
        self.frames(3)
        self.assertEqual((self.arm.get(0x23e), self.arm.said()), (2, [(4, 1, 0, 0, 0)] * 2))
        self.assertEqual(self.arm.dsp.reported, ["a frame of the kind 6 isn't modelled: it goes by",
                                                 "a frame of the unknown kind 1e goes by"])

    def test_the_word_past_layer_1(self):
        self.arm.put(0xfe0, 3)
        self.arm.write(dsp.INT_CLR, 2)
        self.arm.run(50)
        self.assertEqual((self.arm.get(0xfe4), len(self.arm.unmodelled_notes)), (0, 1))


class Catalogue(unittest.TestCase):
    """dsp.py knows the commands and the frames of docs/dsp-messages.csv, and no others."""

    def numbers(self, kind):
        return [int(m.number, 16) for m in mailbox.load_messages() if m.kind == kind and m.number != "any"]

    def test_the_commands(self):
        answered = {0x00, 0x01, 0x02, 0x1b, 0x1f}
        self.assertEqual(sorted([*answered, *dsp.TAKEN, *dsp.UNANSWERED]), self.numbers("command"))

    def test_the_frames(self):
        modelled = {dsp.EMPTY, dsp.SLEEP, dsp.RECEIVE, dsp.SEARCH, dsp.READ_SYNC, dsp.MEASURE}
        self.assertEqual(sorted([*modelled, *dsp.UNMODELLED_FRAMES]), self.numbers("frame"))


if __name__ == "__main__":
    unittest.main()
