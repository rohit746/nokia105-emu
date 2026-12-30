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
from array import array
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import dsp  # noqa: E402
import mailbox  # noqa: E402
import speech  # noqa: E402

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

    def queue(self, first, number=0, count=0, cell=0, channels=NO_CHANNELS, place=0, more=(0xffff,) * 3, how=0, sims=0):
        """One frame, as 0x0402dd52 queues it; its place in the ring."""
        at = (self.get(0x23c) + 1) % 26
        high = number >> 16 << 9 | how
        for i, word in enumerate((first, high, number & 0xffff, count, cell, 0, *channels, place << 10 | sims)):
            self.put(22 * at + 2 * i, word)
        for i, word in enumerate(more):
            self.put(0xeea + 6 * at + 2 * i, word)
        self.put(0x23c, at)
        return at

    def give(self, kind, data):
        """A block to send: 0x0402dece, and the command 04."""
        at = (self.get(0x338) + 1) % 4
        self.put(0x240 + 62 * at, kind)
        for i, byte in enumerate(zip(data[::2], (*data[1::2], 0))):
            self.put(0x248 + 62 * at + 2 * i, byte[0] << 8 | byte[1])
        self.put(0x338, at)
        self.send(4, kind, 1)

    def block(self, at):
        """The halfwords of a received block."""
        return [self.get(0x40c + 72 * at + 2 * i) for i in range(36)]

    def said(self):
        return [message[1:] for message in self.heard]

    def noted(self, what):
        return [values for kind, *values in self.notes if kind == what]


class Cell:
    """A cell whose frames have the number 1000 when the phone is switched on.
    syncs: in which of them its burst is; blocks: frame -> what it sends."""
    BURST = bytes([0x14, 1, 2, 3])

    def __init__(self, level=0x3c0, syncs=(), blocks=None, time=0):
        self.level, self.syncs, self.blocks, self.time = level, syncs, blocks or {}, time
        self.got = []

    def frame(self, ticks):
        return 1000 + ticks

    def sync(self, frame):
        return self.BURST if frame in self.syncs else None

    def downlink(self, frame, slot=0):
        self.got.append(("asked", frame, slot))
        return self.blocks.get(frame)

    def uplink(self, frame, data, cipher=None, slot=0):
        self.got.append(("block", frame, data, cipher, slot))

    def access(self, frame, asked, colours, slot=0):
        self.got.append(("access", frame, asked, colours, slot))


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

    def test_the_frames_of_one_sim_end(self):
        """Those queued for no other become empty, but their marks and what comes later count."""
        cell = Cell(blocks={})
        self.start({0x14: cell})
        own, both, sleep, nobodys = (self.arm.queue(kind, how=0x93, count=2 * (kind == 1), channels=(0x14, *NO_CHANNELS[1:]), sims=sims)
                                     for kind, sims in ((0x8202, 1), (0x8202, 3), (0x8201, 1), (0x8202, 0)))
        self.arm.send(2, 1)
        self.arm.run(1)
        self.assertEqual([self.arm.get(22 * at) for at in (own, both, sleep, nobodys)], [0x8200, 0x8202, 0x8201, 0x8202])
        self.arm.queue(0x8202, how=0x93, channels=(0x14, *NO_CHANNELS[1:]), sims=1)
        self.awake()
        self.frames(6)
        self.assertEqual((len(self.arm.noted("block")), sum(said[0] == 4 for said in self.arm.said())), (3, 5))
        self.assertEqual(self.arm.dsp.reported, [])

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
        """The burst comes in the fourth frame of the search, the one before is the
        frequency's; it says so, with the time of the cell inside the frame (0x040491ec)."""
        cell = Cell(syncs=(1001, 1004, 1005), time=0x123)
        self.start({0x14: cell})
        self.awake()
        self.arm.queue(9, number=5 << 16 | 0x26, count=13, cell=0xff, channels=(0x7814, *NO_CHANNELS[1:]), place=0x1f)
        self.frames(14)
        self.assertEqual((self.arm.get(0x5bc), self.arm.said()), (1, [(1, 0, 0, 0, 0)]))
        self.assertEqual(self.arm.block(1)[:11], [1, 0, 0x26, 0x1f05, 13 << 8 | 4, 0, 0, 0x123, 0xff, 0x1401, 0x0203])

    def test_a_burst_that_begins_a_search_isnt_found(self):
        """Its frequency burst was over."""
        self.start({0x14: Cell(syncs=(1001,))})
        self.awake()
        self.arm.queue(9, count=13, channels=(0x14, *NO_CHANNELS[1:]), place=2)
        self.frames(14)
        self.assertEqual(self.arm.said(), [(8, 2, 0, 0, 0)])

    def test_a_burst_that_is_read_again(self):
        self.start({0x14: Cell(syncs=(1002,))})
        self.awake()
        for _ in range(2):
            self.arm.queue(0xa, channels=(0x14, *NO_CHANNELS[1:]), place=2)
        self.frames(2)
        self.assertEqual(self.arm.said(), [(8, 2, 0, 0, 0), (1, 0, 0, 0, 0)])
        self.assertEqual(self.arm.block(1)[4], 0)           # there was no search

    def read(self, kind, channel=0x14, frame=2, count=0, more=(0xffff,) * 3, others=NO_CHANNELS[1:], how=0, cell=0):
        for n in range(4):
            self.arm.queue(frame, number=0x50 + n, count=count, cell=cell * (n == 3), channels=(channel, *others), place=3,
                           how=kind << 4 | n | how, sims=1, more=more)
        self.frames(4)

    def test_a_block(self):
        """What the cell sent in these four frames, whatever number the phone has for them."""
        cell = Cell(blocks={1004: (b"\x55\x06", None)})
        self.start({0x14: cell})
        self.awake()
        for channel in (0x14, 0x15):
            self.read(7, channel, count=5 << 8)
        self.assertEqual(self.arm.noted("block"), [[7, 0, 0x53, 3], [7, 1, 0x53, 3]])       # by its last burst; the other broken
        self.assertEqual((cell.got, self.arm.block(1)[9]), ([("asked", 1004, 5)], 0x5506))
        self.assertEqual(self.arm.said().count((1, 0, 0, 0, 0)), 2)
        self.assertEqual((self.arm.block(1)[5], self.arm.block(2)[5]), (0, 0))

    def test_a_paging_block_says_for_which_sim(self):
        """0x04049c56 counts it for none else."""
        self.start({0x14: Cell(blocks={1004: (b"\x15", None)})})
        self.awake()
        self.read(9)
        self.assertEqual(self.arm.block(1)[5], 1 << 12)

    def test_levels_beside_a_block(self):
        """Of the channel that it is read on too, as layer 1 leaves that out of the others (0x04055466)."""
        self.start({0x14: Cell(level=0x3c0), 0x21: Cell(level=0x200)})
        self.awake()
        self.arm.queue(2, how=0x90, channels=(0x14, 0x21, 0x3ff, 0xffff), more=(0x7c22, 0x3ff, 0xffff))
        self.frames()
        self.assertEqual(self.arm.noted("level"), [[0x14, 0x3c0, 1], [0x21, 0x200, 1], [0x22, dsp.NOISE, 1]])
        self.assertEqual(self.arm.said(), [(5, 0, 0, 0, 0)])

    def test_a_block_that_is_sent(self):
        """It goes out with the next four bursts of its kind, and once."""
        cell = Cell()
        self.start({0x14: cell})
        self.awake()
        data = bytes(range(1, 24))
        self.arm.give(2, data)
        self.arm.run(1)
        self.assertEqual(self.arm.get(0x33a), 1)
        for kind in (1, 2, 2):
            for n in range(4):
                self.arm.queue(5, how=n << 2, count=kind << 12 | 3 << 8, channels=(0xffff, 0x14, 0xffff, 0xffff))
        self.frames(12)
        self.assertEqual(cell.got, [("block", 1008, data, None, 3)])
        self.assertEqual(self.arm.noted("sent"), [[2, 23]])

    def test_a_block_each_way_in_the_same_frames(self):
        cell = Cell(blocks={1004: (b"\x03", None)})
        self.start({0x14: cell})
        self.awake()
        self.arm.give(1, bytes(23))
        for n in range(4):
            self.arm.queue(3, how=5 << 4 | n << 2 | n, count=1 << 12, channels=(0x14, 0x14, 0xffff, 0xffff))
        self.frames(4)
        self.assertEqual([what for what, *_ in cell.got], ["asked", "block"])

    def test_an_access_burst(self):
        """The mark for it says the burst's byte and the number that its frame has
        for the phone, or the phone stops (0x0404840e)."""
        for kind in (6, 7, 8):
            cell = Cell()
            self.start({0x14: cell})
            self.awake()
            self.arm.give(0, bytes([0, 0o11, 0, 0x1d]))
            self.arm.queue(0xa000 | kind, number=5 << 16 | 0x26, channels=(0xffff, 0x14, 0xffff, 0xffff))
            self.frames()
            self.assertEqual((cell.got, self.arm.said()[-1]), ([("access", 1001, 0x1d, 0o11, 0)], (4, 0x10, 0x1d, 5, 0x26)))
            self.assertEqual(len(self.arm.dsp.reported), kind == 8)     # the traffic beside it

    def test_a_block_with_another_cipher_is_broken(self):
        key = bytes(range(8))
        blocks = {1000 + 4 * n: (b"\x03", cipher) for n, cipher in enumerate((None, None, (1, key), (1, bytes(8)), None), 1)}
        cell = Cell(blocks=blocks)
        self.start({0x14: cell})
        self.awake()
        self.arm.send(5, 1, 0)
        self.arm.send(0x1e, *(key[n] << 8 | key[n + 1] for n in range(0, 8, 2)))
        self.arm.run(0.2)
        self.read(5)                        # it counts from the marked frame on only: +2, bit 8
        for how in (0x100, 0, 0):
            self.read(5, how=how)
        self.read(7)                        # what is for all is never ciphered
        self.assertEqual([broken for _, broken, *_ in self.arm.noted("block")], [0, 1, 0, 1, 0])
        self.arm.give(2, bytes(23))
        for n in range(4):
            self.arm.queue(5, how=n << 2, count=2 << 12, channels=(0xffff, 0x14, 0xffff, 0xffff))
        self.frames(4)
        self.assertEqual(cell.got[-1][3], (1, key))
        self.arm.send(5, 0)
        self.arm.run(0.2)
        self.arm.queue(0, how=0x100)
        self.frames()
        self.assertIsNone(self.arm.dsp.cipher)

    def test_a_period_ends(self):
        """Bit 15 of a frame's +8: layer 1 makes its report of it (0x04048ab2)."""
        cell = Cell(level=0x3c0, blocks={1004: (b"\5\0", None)})
        self.start({0x14: cell})
        self.awake()
        self.read(3, cell=0x8000)
        self.assertEqual(self.arm.said()[-1], (3, 60, 60, 0, 0))
        self.arm.dsp.cells.clear()
        self.read(3, cell=0x8000)
        self.assertEqual(self.arm.said()[-1], (3, 0, 0, 7, 7))

    def test_no_frame_in_time(self):
        """On a cell the DSP sleeps for four frames then, and says so in the last;
        with the command 01 it goes on where it would have been (0x0402e9d8)."""
        self.awake()
        self.arm.queue(0x8200)
        self.frames(5)
        self.assertEqual(self.arm.said(), [(4, 1, 0, 0, 0)])            # without a cell it only waits
        self.arm.send(3, 2)
        self.arm.queue(0x8200)
        self.frames(2)
        begin = self.arm.heard[-1][0]
        late = self.arm.queue(0x8200)
        self.frames(8)
        (when, *said), = self.arm.heard[2:]
        self.assertEqual((said, round((when - begin) / FRAME_MS, 2)), ([0x1a, 0, 0, 0, 0], 4))
        self.assertIn("it slept 1 times for want of frames", self.arm.dsp.summary())
        self.arm.put(0x23c, late - 1)       # the ARM drops what came too late
        self.arm.queue(0x8400)
        self.arm.send(1, 1)
        self.frames(1.5)
        self.assertEqual(self.arm.said()[-1], (4, 2, 0, 0, 0))
        self.arm.send(2, 0xff)
        self.frames(20)
        self.assertEqual(self.arm.dsp.seen["sleep"], 1)

    def test_cells_have_their_own_time(self):
        """It goes on while the frames stand."""
        cell = Cell()
        self.start({0x14: cell})
        self.awake()
        self.read(7)
        self.arm.send(2, 0xff)
        self.frames(100)
        self.awake()
        self.read(7)
        self.assertAlmostEqual(cell.got[1][1] - cell.got[0][1], 104, delta=1)

    def test_other_frames_go_by(self):
        self.awake()
        for first in (0x820e, 0x821e):
            self.arm.queue(first)
        self.frames(3)
        self.assertEqual((self.arm.get(0x23e), self.arm.said()), (2, [(4, 1, 0, 0, 0)] * 2))
        self.assertEqual(self.arm.dsp.reported, ["a frame of the kind e isn't modelled: it goes by",
                                                 "a frame of the unknown kind 1e goes by"])

    def test_the_word_past_layer_1(self):
        self.arm.put(0xfe0, 3)
        self.arm.write(dsp.INT_CLR, 2)
        self.arm.run(50)
        self.assertEqual((self.arm.get(0xfe4), len(self.arm.unmodelled_notes)), (0, 1))


class Call(unittest.TestCase):
    """A traffic channel, and the speech on its way (0x04053dee, 0x0405117a, 0x04051198)."""

    def setUp(self):
        self.cell = Cell()
        self.arm = Arm({0x14: self.cell})
        self.played = []
        self.phone = self.arm.dsp.speech = speech.Phone(speech.Tone(440), self.played.append)
        self.arm.reset(rom=False)
        self.arm.regs[dsp.INT_STS] = 0
        self.arm.send(1)
        self.arm.run(1)

    def block(self, mode=None):
        """The four frames of a block each way, as 0x0404e0b2 fills them; the first may have a new mode of the channel."""
        if mode is not None:
            self.arm.put(0x3e8, mode)
        for n in range(4):
            self.arm.queue(4 | (0x8800 if n == 2 else 0), how=2 << 4 | n << 2 | n, count=3 << 12 | 1 << 8,
                           cell=(1 << 12) * (mode is not None and n == 0), channels=(0x14, 0x14, 0xffff, 0xffff))
        self.arm.run(4 * FRAME_MS)
        self.arm.put(0x6b2, self.arm.get(0x6b0))        # it takes the levels

    def sent(self):
        return [data for what, *rest in self.cell.got if what == "block" for data in rest[1:2]]

    def test_speech_each_way(self):
        """What the cell sends is heard, and what the microphone hears is sent, 20 ms at a time."""
        theirs = speech.Coder()
        tone = speech.Tone(1000)
        self.cell.downlink = lambda frame, slot=0: (theirs.frame(tone.next()), None)
        self.arm.send(6, 1, 1)
        self.block(mode=1)
        for n in range(1, 40):
            if n % 3 == 0:              # the slow channel's frame, or an idle one
                self.arm.queue(0)
                self.arm.run(FRAME_MS)
            self.block()
        self.assertEqual({len(data) for data in self.sent()}, {speech.BYTES})
        self.assertEqual(self.arm.noted("block"), [])               # the ARM hears nothing of it
        self.assertIn((4, 4, 0, 0, 0), self.arm.said())             # but is asked for a block in each
        ours = speech.Decoder()
        heard = [sample for data in self.sent() for sample in ours.samples(data)]
        for samples, hertz in ((heard, 440), ([sample for piece in self.played for sample in piece], 1000)):
            pure, peak = speech.strength(samples[800:4800], hertz)
            self.assertGreater(pure, 0.98)
            self.assertAlmostEqual(peak, speech.TONE_PEAK, delta=0.1 * speech.TONE_PEAK)
        self.assertEqual(self.arm.dsp.reported, [])

    def test_nothing_is_said_before_speech_is_on(self):
        self.cell.blocks = {1000 + n: (speech.Coder().frame(speech.Tone(1000).next()), None) for n in range(100)}
        self.block(mode=1)
        for _ in range(5):
            self.block()
        ours = speech.Decoder()
        self.assertEqual({sample for data in self.sent() for sample in ours.samples(data)[80:] if abs(sample) > 50}, set())
        self.assertEqual((self.played, len(self.sent())), ([], 6))

    def test_the_channel_for_signalling_only(self):
        self.arm.send(6, 1, 1)
        self.block(mode=7)
        self.block()
        self.assertEqual((self.sent(), self.arm.dsp.reported), ([], []))

    def test_another_codec(self):
        self.block(mode=4)
        self.assertEqual((self.sent(), self.arm.dsp.reported), ([], ["speech of the kind 4 isn't modelled: nothing is heard"]))

    def test_a_message_in_place_of_speech(self):
        """Both ways: the ARM gets it as a block of the type 4, and its own goes out once."""
        message = bytes(range(1, 24))
        self.cell.blocks = {1000 + n: (message, None) for n in range(100)}
        self.block(mode=1)
        self.arm.give(3, message[::-1])
        self.block()
        self.block()
        self.assertEqual(self.arm.noted("block")[0][:2], [4, 0])
        self.assertEqual(self.arm.block(1)[9], 0x0102)
        self.assertEqual([data == message[::-1] for data in self.sent()], [False, True, False])
        self.assertEqual(self.arm.noted("sent"), [[3, 23]])

    def test_speech_with_another_cipher_isnt_heard(self):
        self.cell.blocks = {1000 + n: (speech.Coder().frame(speech.Tone(1000).next()), (1, b"k" * 8)) for n in range(200)}
        self.arm.send(6, 1, 1)
        self.block(mode=1)
        for _ in range(9):
            self.block()
        self.assertEqual({sample for piece in self.played for sample in piece}, {0})

    def test_off_at_once(self):
        """The command 06 with 1 as its third number is waited for (0x04050b00)."""
        self.arm.send(6, 0, 0, 1)
        self.arm.run(5)
        self.assertEqual(self.arm.said(), [(0x31, 0, 0, 0, 0)])

    def exchange(self, ms, gain=1):
        """Time goes by, and the ARM gives back what it gets with every second message 14, louder."""
        for _ in range(int(ms)):
            seen = len(self.arm.heard)
            self.arm.run(1)
            for _ in [m for m in self.arm.heard[seen:] if m[1] == 0x14]:
                self.count = self.count + 1
                if self.count % 2 == 0:
                    for place, back, counted in (dsp.SPEECH_UP, dsp.SPEECH_DOWN):
                        for n in range(0, 2 * speech.SAMPLES, 2):
                            sample = self.arm.get(place + n)
                            self.arm.dsp.put(back + n, int(gain * (sample - (sample >> 15 << 16))))
                        self.arm.dsp.put(counted, self.arm.get(counted) + 1)

    def test_speech_through_the_arm(self):
        """Two messages for each 20 ms; what the ARM gives back is what goes on."""
        self.count = 0
        self.arm.send(0x37, 1)
        self.arm.send(6, 1, 1)
        self.phone.heard.extend([array("h", [1000] * 160), array("h", [2000] * 160)])
        self.exchange(101, gain=0.5)
        self.assertEqual(self.count, 11)
        self.assertEqual([piece[0] for piece in self.played], [500, 1000, 0, 0, 0])
        said = [sample for piece in self.phone.said for sample in piece]
        self.assertAlmostEqual(max(said), speech.TONE_PEAK / 2, delta=100)
        self.assertEqual(self.arm.dsp.seen["late piece"], 2)        # the first of each way has none before it
        self.arm.run(60)                                            # the ARM gives nothing back any more
        self.assertEqual(self.arm.dsp.seen["late piece"], 8)
        self.arm.send(0x37, 0)
        self.arm.send(6, 0, 0)
        self.arm.run(10)
        heard = len(self.arm.heard)
        self.arm.run(100)
        self.assertEqual(len(self.arm.heard), heard)

    def test_the_microphone_is_muted(self):
        self.arm.send(6, 1, 1)
        self.arm.run(50)
        self.assertGreater(max(self.phone.said[-1]), 5000)
        self.arm.send(0x14, 1)
        self.arm.run(50)
        self.assertEqual(set(self.phone.said[-1]), {0})
        self.arm.send(0x14, 0)
        self.arm.run(50)
        self.assertGreater(max(self.phone.said[-1]), 5000)

    def test_a_microphone_that_is_off(self):
        self.phone.listens = lambda: False
        self.arm.send(6, 1, 1)
        self.arm.run(50)
        self.assertEqual(set(self.phone.said[-1]), {0})

    def test_tones(self):
        """That the other party's phone rings, and those of a key."""
        self.arm.send(6, 1, 1)
        for command, tones, peak in (((0xf, 450, 0, 0, 0x800), (450,), 0x800), ((0xb, 8, 0, 0x1000), (852, 1209), 0x1000),
                                     ((0xb, 13, 0, 0x1000), (941, 1336), 0x1000)):
            self.arm.send(*command)
            self.arm.run(20)
            self.played.clear()
            self.arm.run(1000)
            samples = [sample for piece in self.played for sample in piece]
            for hertz in tones:
                self.assertAlmostEqual(speech.strength(samples, hertz)[1], peak, delta=0.05 * peak)
            self.assertAlmostEqual(sum(speech.strength(samples, hertz)[0] for hertz in tones), 1, delta=0.02)
        self.arm.send(0x12)
        self.arm.run(20)
        self.played.clear()
        self.arm.run(100)
        self.assertEqual({sample for piece in self.played for sample in piece}, {0})

    def test_a_cell_is_searched_in_the_idle_frames(self):
        """A frame of the kind c and up to 12 of the kind d: only a burst is told."""
        self.arm.dsp.cells[0x21] = Cell(syncs=(1003,))
        for kind in (0xc, 0xd, 0xd):
            self.arm.queue(kind, count=13, cell=0x1f, channels=(0x21, *NO_CHANNELS[1:]), place=0x1e)
        self.arm.run(3.5 * FRAME_MS)
        self.assertEqual(([m[0] for m in self.arm.said()], [block[:2] for block in self.arm.noted("block")]), ([1], [[1, 0]]))
        self.assertEqual(self.arm.block(1)[9], 0x1401)


class Catalogue(unittest.TestCase):
    """dsp.py knows the commands and the frames of docs/dsp-messages.csv, and no others."""

    def numbers(self, kind):
        return [int(m.number, 16) for m in mailbox.load_messages() if m.kind == kind and m.number != "any"]

    def test_the_commands(self):
        answered = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0b, 0x0f, 0x12, 0x14, 0x1b, 0x1e, 0x1f, 0x37}
        self.assertEqual(sorted([*answered, *dsp.TAKEN, *dsp.UNANSWERED]), self.numbers("command"))

    def test_the_frames(self):
        modelled = {dsp.EMPTY, dsp.SLEEP, dsp.SEARCH, dsp.READ_SYNC, dsp.SEARCH_IDLE, dsp.SEARCH_ON, dsp.ACCESS, *dsp.MEASURED}
        self.assertEqual(sorted([*modelled, *dsp.UNMODELLED_FRAMES]), self.numbers("frame"))


if __name__ == "__main__":
    unittest.main()
