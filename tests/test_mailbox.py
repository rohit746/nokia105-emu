#!/usr/bin/env python3
"""Tests of the DSP's mailbox (docs/DSP.md): its two files, the search for accesses
in made-up code, the DSP that tools/dspplay.py plays, and the captured sessions.
They need no dump; make mailbox compares all of it with the firmware.

usage: .venv/bin/python -I tests/test_mailbox.py   (make unit)
"""
import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import dspaccess  # noqa: E402
import dspplay  # noqa: E402
import ledger  # noqa: E402
import mailbox  # noqa: E402
import segments  # noqa: E402

CODE, DATA = 0x50001000, dspaccess.RAM[0] + 0xf8
SHARED = dspaccess.SHARED[0]


# Thumb, as numbers

def ldr_literal(register, words):
    return 0x4800 | register << 8 | words


def bl(at, target):
    offset = target - (at + 4)
    return 0xf000 | offset >> 12 & 0x7ff, 0xf800 | offset >> 1 & 0x7ff


PUSH, POP, BX_LR, NOP = 0xb510, 0xbd10, 0x4770, 0x46c0
STRH_R1_R0, LDRH_R1_R0, LDR_R0_R0 = 0x8001, 0x8801, 0x6800      # with the offset 0


def half(ins, offset):
    return ins | offset // 2 << 6


class Accesses(unittest.TestCase):
    """tools/dspaccess.py on code of our own."""

    def find(self, functions, data=b"", kept=()):
        """{(function, how, place, loose)} for functions of (halfwords, literals), 0x40 bytes apart."""
        raw = b""
        for halves, literals in functions:
            body = struct.pack(f"<{len(halves)}H", *halves).ljust(0x20, b"\0")
            raw += (body + struct.pack(f"<{len(literals)}I", *literals)).ljust(0x40, b"\0")
        parts = [segments.Segment("kern", CODE, segments.PF_R | segments.PF_X, raw)]
        if data:
            parts.append(segments.Segment("kern_data2", DATA, segments.PF_R | segments.PF_W, data))
        rows = [ledger.Row(f"0x{CODE + 0x40 * i:08x}", "thumb", f"f{i}", "dsp", "L1", "") for i in range(len(functions))]
        self.finder = dspaccess.Finder(parts, rows)
        return {((u.function - CODE) // 0x40, u.how, u.place - SHARED, u.loose)
                for u in mailbox.uses(self.finder, self.finder.find())}

    @staticmethod
    def literal(at, slot=0):
        """The offset of a literal for the instruction number at."""
        return (0x20 + 4 * slot - (2 * at + 4 & ~3)) // 4

    def test_a_number_in_the_code(self):
        write = [ldr_literal(0, self.literal(0)), half(STRH_R1_R0, 2), half(LDRH_R1_R0, 0x3c), BX_LR]
        self.assertEqual(self.find([(write, [SHARED])]), {(0, "W", 2, False), (0, "R", 0x3c, False)})

    def test_a_number_that_is_made(self):
        code = [0x2003, 0x0700, half(LDRH_R1_R0, 6), BX_LR]             # movs r0, #3; lsls r0, r0, #28
        self.assertEqual(self.find([(code, [])]), {(0, "R", 6, False)})

    def test_a_number_that_is_no_pointer(self):
        self.assertEqual(self.find([([ldr_literal(0, self.literal(0)), BX_LR], [SHARED])]), set())

    def test_a_word_that_keeps_the_pointer(self):
        code = [ldr_literal(0, self.literal(0)), LDR_R0_R0 | 3 << 6, half(STRH_R1_R0, 8), BX_LR]    # ldr r0, [r0, #0xc]
        self.assertEqual(self.find([(code, [DATA])], struct.pack("<4I", 0, 0, 0, SHARED)), {(0, "W", 8, False)})

    def test_a_word_that_gets_it_first(self):
        put = [ldr_literal(0, self.literal(0)), ldr_literal(1, self.literal(1, 1)), 0x6048, BX_LR]  # str r0, [r1, #4]
        take = [ldr_literal(0, self.literal(0)), LDR_R0_R0 | 1 << 6, half(LDRH_R1_R0, 4), BX_LR]
        self.assertEqual(self.find([(put, [SHARED + 0x10, DATA]), (take, [DATA])], bytes(16)), {(1, "R", 0x14, False)})

    def test_a_ring(self):
        code = [PUSH, ldr_literal(0, self.literal(1)), 0x1880, half(STRH_R1_R0, 0x3c), POP]         # adds r0, r0, r2
        self.assertEqual(self.find([(code, [SHARED + 0x300])]), {(0, "W", 0x33c, True)})

    def test_a_helper_counts_for_its_caller(self):
        caller = [PUSH, ldr_literal(0, self.literal(1)), *bl(CODE + 4, CODE + 0x40), POP]
        helper = [half(STRH_R1_R0, 2), BX_LR]
        self.assertEqual(self.find([(caller, [SHARED + 0x20]), (helper, [])]), {(0, "W", 0x20, False)})

    def test_a_pointer_that_isnt_used_by_the_callee(self):
        caller = [PUSH, ldr_literal(0, self.literal(1)), *bl(CODE + 4, CODE + 0x40), POP]
        self.assertEqual(self.find([(caller, [SHARED]), ([0x2000, BX_LR], [])]), set())

    def test_a_function_that_returns_it(self):
        gives = [ldr_literal(0, self.literal(0)), BX_LR]
        caller = [PUSH, *bl(CODE + 0x42, CODE), half(LDRH_R1_R0, 0x10), POP]
        self.assertEqual(self.find([(gives, [SHARED]), (caller, [])]), {(1, "R", 0x10, False)})

    def test_two_ways(self):
        # cmp r2, #0; beq over; adds r0, #0x20; over: strh
        code = [ldr_literal(0, self.literal(0)), 0x2a00, 0xd000, 0x3020, half(STRH_R1_R0, 0), BX_LR]
        self.assertEqual(self.find([(code, [SHARED])]), {(0, "W", 0, False), (0, "W", 0, True)})

    def test_meet(self):
        a, b = dspaccess.number(SHARED + 8), dspaccess.number(SHARED + 2)
        self.assertEqual(dspaccess.meet(a, b), (SHARED + 2, True, 0))
        self.assertEqual(dspaccess.meet(a, dspaccess.ANY), (SHARED + 8, True, 0))
        self.assertEqual(dspaccess.meet(dspaccess.number(5), dspaccess.number(6)), dspaccess.ANY)


FIELD = mailbox.Field(0x33c, 2, 8, 10, "number", "a number", "ARM", (0x50001000,), (), ("command",), "observed")
COMMAND = mailbox.Message("command", "05", "five", "ARM > DSP", "", (0x50001000,), "nothing", "nothing", "observed", "")


class Rows(unittest.TestCase):
    """What tools/mailbox.py finds wrong."""

    def firmware(self, *uses, **more):
        have = {"uses": uses or (self.use(0x33c),), "commands": {"05": {0x50001000}}, "blocks_out": {}, "messages": set(),
                "tables": set(), "queue": set(), "blocks_in": set(), "unknown": set()}
        return SimpleNamespace(**{**have, **more})

    @staticmethod
    def use(place, how="W", loose=False, size=2, function=0x50001000):
        return mailbox.Use(0x50001010, function, how, SHARED + place, loose, size)

    def wrong(self, firmware, memory=(FIELD,), messages=(COMMAND,)):
        return "\n".join(mailbox.problems(firmware, memory, messages))

    def test_nothing_wrong(self):
        self.assertEqual(self.wrong(self.firmware()), "")

    def test_an_access_without_a_row(self):
        for use in (self.use(0x33e), self.use(0x33c, "R"), self.use(0x33c, function=0x50002000), self.use(0x38c),
                    self.use(0x33e, loose=True), self.use(0x33c, size=4)):
            self.assertIn("no field has it", self.wrong(self.firmware(self.use(0x33c), use)), use)

    def test_the_entries_of_a_ring(self):
        self.assertEqual(self.wrong(self.firmware(self.use(0x33c + 70), self.use(0x33c, loose=True))), "")
        self.assertIn("no field has it", self.wrong(self.firmware(self.use(0x33c), self.use(0x33c + 80))))

    def test_a_function_that_doesnt_touch_it(self):
        more = FIELD._replace(writes=(0x50001000, 0x50002000))
        self.assertEqual(self.wrong(self.firmware(), (more,)), "number: 0x50002000 doesn't write it")

    def test_commands(self):
        self.assertIn("command 06: 0x50002000 sends it", self.wrong(self.firmware(commands={"05": {0x50001000}, "06": {0x50002000}})))
        self.assertIn("command 05: 0x50001000 doesn't send it", self.wrong(self.firmware(commands={})))

    def test_messages_frames_and_blocks(self):
        self.assertIn("message 07: no row", self.wrong(self.firmware(messages={"07"})))
        self.assertIn("message 09: the firmware doesn't know it",
                      self.wrong(self.firmware(), messages=(COMMAND, COMMAND._replace(kind="message", number="09"))))
        self.assertIn("frame: 0x50002000 is in no row", self.wrong(self.firmware(queue={0x50002000})))
        self.assertIn("block_in: 0x50002000 is in no row", self.wrong(self.firmware(blocks_in={0x50002000})))
        self.assertIn("that nobody knows", self.wrong(self.firmware(unknown={0x50002000})))

    def test_a_field_that_leads_nowhere(self):
        self.assertIn("the catalogue has no value x", self.wrong(self.firmware(), (FIELD._replace(rows=("value x",)),)))

    def test_the_files_themselves(self):
        def found(memory=(FIELD,), messages=(COMMAND,), known=(0x50001000,)):
            return "\n".join(mailbox.file_problems(memory, messages, known))
        self.assertEqual(found(), "")
        self.assertIn("isn't in the ledger", found(known=()))
        self.assertIn("is there twice", found(memory=(FIELD, FIELD)))
        self.assertIn("isn't sorted", found(messages=(COMMAND, COMMAND._replace(number="04"))))
        self.assertIn("a column is wrong", found(messages=(COMMAND._replace(needs=""),)))
        self.assertIn("no field leads to it", found(memory=(FIELD._replace(rows=("frame",)),)))

    def test_the_real_files(self):
        self.assertEqual(list(mailbox.file_problems(mailbox.load_memory(), mailbox.load_messages(),
                                                    mailbox.known_addresses(ledger.load()))), [])


class Played(unittest.TestCase):
    """The DSP of tools/dspplay.py, with a dictionary for the memory."""

    def setUp(self):
        self.start()

    def start(self, **more):
        self.memory, self.waiting, self.notes, self.interrupts, self.now = {}, [], [], 0, 0
        self.player = dspplay.Player(lambda place: self.memory.get(place, 0), self.memory.__setitem__, self.later,
                                     self.interrupt, lambda *note: self.notes.append(note), **more)

    def later(self, ms, function):
        self.waiting.append((self.now + ms, function))

    def interrupt(self):
        self.interrupts += 1

    def run_for(self, ms):
        end = self.now + ms
        while due := sorted((w for w in self.waiting if w[0] <= end), key=lambda w: w[0]):
            self.waiting.remove(due[0])
            self.now = due[0][0]
            due[0][1]()
        self.now = end

    def send(self, *values):
        self.player.add(dspplay.COMMANDS, (*values, 0, 0, 0, 0)[:5])
        self.player.take()

    def queue(self, *words, more=(0xffff,) * 3):
        at = (self.memory.get(dspplay.FRAMES_END, 0) + 1) % dspplay.FRAMES
        words = [*words, *[0] * (6 - len(words)), *[0xffff] * 5][:11] if len(words) <= 6 else list(words)
        for i, word in enumerate(words):
            self.memory[at * dspplay.FRAME + 2 * i] = word
        for i, word in enumerate(more):
            self.memory[dspplay.MORE + 6 * at + 2 * i] = word
        self.memory[dspplay.FRAMES_END] = at

    def said(self, what="message"):
        return [values for kind, values in self.notes if kind == what]

    def test_a_table_is_taken(self):
        self.send(0, 5)
        self.assertEqual((self.memory[0x38e], self.said()), (self.memory[0x38c], []))
        self.run_for(5)
        self.assertEqual((self.said(), self.interrupts), ([(0x0f, 1, 1, 1, 0)], 1))
        self.assertEqual([self.memory[0x390 + 10 + 2 * i] for i in range(4)], [0x0f, 1, 1, 1])
        self.send(0, 2)
        self.run_for(5)
        self.assertEqual(self.said()[-1][:2], (0x0f, 2))

    def test_the_rings_go_round(self):
        for n in range(20):
            self.send(0, n)
        self.run_for(5)
        self.assertEqual((len(self.said("command")), len(self.said())), (20, 20))
        self.assertEqual((self.memory[0x38e], self.memory[0x3e0]), (4, 4))

    def test_frames_and_their_marks(self):
        self.queue(0x0000)
        self.queue(0x8200)
        self.queue(0xa006)
        self.run_for(50)
        self.assertEqual(self.said("frame"), [])            # not before the command
        self.send(1)
        self.run_for(50)
        self.assertEqual([f[0] for f in self.said("frame")], [1, 2, 3])
        self.assertEqual([m[:2] for m in self.said()], [(4, 1), (4, 0x10)])
        self.assertEqual(self.memory[dspplay.FRAMES_AT], 3)

    def test_it_stops(self):
        self.send(1)
        self.send(2)
        self.queue(0)
        self.run_for(50)
        self.assertEqual(self.said("frame"), [])
        self.send(0x1b)
        self.run_for(5)
        self.assertEqual(self.said(), [(0, 0, 0, 0, 0)])

    def test_a_sleep_that_ends(self):
        self.queue(0x0001, 0, 0, 0x1ff)
        self.send(1)
        self.run_for(5)
        self.send(0x1f, 3, 1, 1)
        self.queue(0)
        self.run_for(5)
        self.assertEqual(self.said(), [(0x0a, 0x1ff, 2, 1, 0)])
        self.run_for(5)
        self.assertEqual(len(self.said("frame")), 2)        # and the frames go on

    def test_a_sweep(self):
        self.start(cells={7: 5})
        self.queue(0x000b, 0, 0, 0, 0, 0, 0x2806, 0x2807, 0xffff, 0xffff, 0xffff, more=(0x2808, 0xffff, 0xffff))
        self.send(1)
        self.run_for(5)
        self.assertEqual(self.said("level"), [(6, dspplay.WEAK, 1), (7, dspplay.STRONG, 1), (8, dspplay.WEAK, 1)])
        self.assertEqual([self.memory[0x5c0 + 16 + 2 * i] for i in range(4)], [7, dspplay.STRONG, 0, 1])
        self.assertEqual((self.memory[0x6b0], self.said()), (3, [(5, 0, 0, 0, 0)]))

    def test_a_search(self):
        search = 0x0009, 0x0010, 0x26, 13, 0xff, 0, 0x7814, 0xffff, 0xffff, 0xffff, 0x7f00
        self.queue(*search)
        self.send(1)
        self.run_for(5)
        self.assertEqual(self.said(), [(8, 0x1f, 0, 0, 0)])
        self.start(cells={0x14: 0x2a})
        self.queue(*search)
        self.send(1)
        self.run_for(5)
        self.assertEqual((self.said("block"), self.said()), ([(1, 0, 0x26, 0x1f)], [(1, 0, 0, 0, 0)]))
        self.assertEqual((self.memory[0x40c + 72 + 6], self.memory[0x40c + 72 + 16]), (0x1f00, 0xff))
        self.assertEqual(self.memory[0x40c + 72 + 18] >> 10, 0x2a)      # the cell's code, in the high byte

    def test_a_block(self):
        for n in range(4):
            self.queue(0x0002, 0x0070 | n, 0x50 + n, 0, 0x500, 0, 0x7814, 0xffff, 0xffff, 0xffff, 0x7dff)
        self.send(1)
        self.run_for(20)
        self.assertEqual(self.said("block"), [(7, 0, 0x53, 0x1f)])      # by the frame of its last burst

    def test_what_is_left_out(self):
        for without, values in (("tables", (0, 1)), ("stopped", (0x1b,)), ("slept", (0x1f, 3, 1, 1))):
            self.start(without=(without,))
            self.send(*values)
            self.run_for(50)
            self.assertEqual(self.said(), [], without)
        self.start(without=("frames",))
        self.queue(0x8200)
        self.send(1)
        self.run_for(50)
        self.assertEqual(self.said("frame"), [])

    def test_a_burst(self):
        """By the formula of 0x0405767e."""
        for frame in (11, 1326 + 21, 2715647 - 50 + 31, 51 * 26 * 700 + 51 * 3 + 41):
            a, b, c, d = dspplay.sync_burst(0x15, frame)
            t1, t2, t3 = (a & 3) << 9 | b << 1 | c >> 7, c >> 2 & 0x1f, ((c & 3) << 1 | d & 1) * 10 + 1
            self.assertEqual((a >> 2, t1, t2, t3), (0x15, frame // 1326, frame % 26, frame % 51))


LATER = "frame", "01"       # it comes only when layer 1 rests, 12 s on: tools/dspplay.py run search --ms 30000


class Sessions(unittest.TestCase):
    """The captured sessions against the catalogue."""

    @classmethod
    def setUpClass(cls):
        cls.sessions = {name: dspplay.load(name) for name in dspplay.SESSIONS}
        cls.rows = {m.key: m for m in mailbox.load_messages()}

    def test_every_number_has_a_row(self):
        for name, lines in self.sessions.items():
            for _, what, *numbers in lines:
                values = [None if n == "-" else int(n, 16) for n in numbers]
                key = {"command": lambda: f"{values[0]:02x}", "message": lambda: f"{values[0] & 0xff:02x}",
                       "frame": lambda: f"{values[1] & 0x1f:02x}", "block": lambda: f"{values[0]:02x}"}.get(what)
                if key:
                    row = self.rows["block_in" if what == "block" else what, key()]
                    self.assertIn(row.seen, ("observed", "played"), f"{name}: {what} {row.number}")
                if what == "command" and values[0] == 0:
                    self.assertIn(("table", f"{values[1]:02x}"), self.rows)

    def test_what_was_seen_is_in_a_session(self):
        seen = {(what, f"{int(numbers[0 if what != 'frame' else 1], 16) & (0x1f if what == 'frame' else 0xff):02x}")
                for lines in self.sessions.values() for _, what, *numbers in lines if what in ("command", "message", "frame")}
        for key, row in self.rows.items():
            if key[0] in ("command", "message", "frame") and key != LATER:
                self.assertEqual(row.seen != "inferred", key in seen, key)

    def test_every_table_is_answered(self):
        search = [line[1:3] for line in self.sessions["search"]]
        self.assertEqual(search.count(("command", "0")), search.count(("message", "f")))
        self.assertEqual([line[1] for line in self.sessions["stub"]].count("message"), 0)

    def test_the_ring_of_frames(self):
        """Each frame is behind the last one; after a stop, the command 1b, the ring starts again."""
        at, starts = 0, 0
        for line in self.sessions["search"]:
            if line[1:3] == ("command", "1b"):
                at, starts = 0, starts + 1
            elif line[1] == "frame":
                self.assertEqual(int(line[2], 16), (at + 1) % dspplay.FRAMES, line)
                at = int(line[2], 16)
        self.assertEqual(starts, 2)

    def test_no_words_of_the_firmware(self):
        """A command says how many words lie ready, and nothing holds the words."""
        self.assertEqual({line[1] for lines in self.sessions.values() for line in lines},
                         {"command", "message", "frame", "level", "block", "state", "signal"})
        for lines in self.sessions.values():
            for line in lines:
                self.assertLessEqual(len(line), 2 + 14)
                if line[1] == "frame":
                    self.assertTrue(all(c == "-" or int(c, 16) < 0x400 for c in line[9:]), line)    # no gains

    def test_differences(self):
        lines = [("1.00", "state", "0"), ("2.00", "signal", "c01")]
        self.assertEqual(list(dspplay.differences(lines, [("1.50", "state", "0"), ("9.00", "signal", "c01")])), [])
        self.assertEqual(list(dspplay.differences(lines, [lines[0], ("2.00", "signal", "c03")])), ["line 2: signal c01 became signal c03"])
        self.assertEqual(list(dspplay.differences(lines, lines[:1])), ["1 lines instead of 2"])

    def test_places_the_code_doesnt_show(self):
        access = dspaccess.Access(0x50001008, "W", SHARED + 2, True, 2, None, 0, ())
        touched = {(0x50001000, "W", SHARED + 0x18), (0x50001000, "R", SHARED + 2), (0x50001000, "W", SHARED)}
        self.assertEqual(len(list(dspplay.unknown_places(touched, [access]))), 2)


if __name__ == "__main__":
    unittest.main()
