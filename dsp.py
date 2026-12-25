"""The DSP, the GSM baseband core, as the ARM sees it: its program isn't run
here, but it takes the ARM's upload and commands and answers them, as far as
layer 1 needs until it searches a cell. docs/DSP.md has all of what the two
say to each other, and how sure that is.

Both share the memory at 0x30000000. The ARM interrupts the DSP with bit 0 of
0x8b000160 (flash 0x1dc16); the DSP interrupts the ARM with bit 2 of
0x8b000140, line 21, which the ARM ends with bit 2 of 0x8b000160 (flash
0x1dc24). Bit 16 of the APB's resets holds the DSP (flash 0x1dbf0, syscon.py).
When it is let go, bit 16 of 0x8b0001a0 says what runs: its ROM, which takes a
program in pieces, or that program (kern 0x4009ab0, 0x400989a).

The ROM answers each bit of the halfword at +0 with the same one at +2: 0, the
ARM is there; 1, a piece lies there; 2, take it, which ends with an interrupt;
3, that was all (kern 0x4009644, 0x400975e).

The program takes commands from their ring at each interrupt, and once it was
told to begin a frame every 4.6 ms from the ring of the frames. Its time only
costs something while there are frames: with none queued, and while it sleeps
or searches, nothing happens until the next one is due.

What it hears comes from `cells`, {channel: cell}, empty as in a cellar. A
cell is an object with
  level               how loud it is, in sixteenths of a dB over -110 dBm
  sync(number)        the 4 bytes of the synchronisation burst that is heard
                      at the frame number, or None
  block(kind, number) the bytes of the block of that type (block_in in
                      docs/dsp-messages.csv) whose last burst came in the frame,
                      or None, which the ARM is told is a broken one
What the phone sends isn't modelled, so nothing gets to a cell yet.

The memory is in dspmem.c but in a run that traces or that Python sees whole
(use_native); then it is in machine.regs like other registers.

No command has an answer for an error, and a message the ARM doesn't know stops
the phone. So what the DSP doesn't know, or knows but can't answer, is said in
the log, in unmodelled.log and in the report, and the ARM hears nothing.
"""
import collections
import ctypes
import sys
from pathlib import Path

import unicorn.arm_const as arm
from unicorn.unicorn_py3.unicorn import uclib

LIB = Path(__file__).resolve().parent / ("libdspmem.dylib" if sys.platform == "darwin" else "libdspmem.so")

SHARED, SIZE = 0x30000000, 0x2000
INT_STS, INT_CLR = 0x8b000140, 0x8b000160
IRQ_LINE = 21
INT_MESSAGE = 1 << 2            # of INT_STS, and of INT_CLR to end it
INT_LINES = 0xc
ASK_TAKE, ASK_STOP = 1 << 0, 1 << 1     # of INT_CLR: the ARM's interrupts
RESET_APB = 1 << 16             # of the APB's resets
START, START_ROM = 0x8b0001a0, 1 << 16

# the halfwords at +0 and +2 while the ROM runs
ANSWER = 2
READY, PIECE, TAKE, LAST = 1, 2, 4, 8
PIECE_PLACE, PIECE_COUNT, PIECE_WORDS = 4, 6, 8

# the rings: place, entries, bytes of an entry; behind them the number of the
# entry that was written last, and of the one that was read last
COMMANDS, MESSAGES, BLOCKS, LEVELS = (0x33c, 8, 10), (0x390, 8, 10), (0x40c, 6, 72), (0x5c0, 30, 8)
FRAMES, FRAME, FRAMES_END, FRAMES_AT, MORE = 26, 0x16, 0x23c, 0x23e, 0xeea
TABLE = 0x6f6                   # where a table or a piece of the patch lies

REPLY_MS = 1                    # until a piece of the program is taken
TAKE_MS, TABLE_MS, STOP_MS = 0.1, 2, 1      # until a command is taken, and until some are answered
FRAME_MS = 120 / 26             # 3GPP TS 45.002, 4.3.1
NONE = 0xffff                   # no channel
NOISE = 5 << 4                  # the level where nobody sends, in sixteenths of a dB over -110 dBm

# commands that nothing is waited for: the DSP takes them, and what they set has no use here
TAKEN = {0x03, 0x05, 0x07, 0x08, 0x09, 0x0a, 0x0d, 0x10, 0x12, 0x14, 0x1a, 0x1d, 0x1e, 0x21, 0x25, 0x26, 0x27,
         0x2d, 0x2e, 0x2f, 0x33, 0x34, 0x38, 0x39, 0x3b, 0x40}
# and those that want something the DSP can't do here: speech, sound, sending, calibration
UNANSWERED = {0x04, 0x06, 0x0b, 0x0c, 0x0f, 0x11, 0x13, 0x1c, 0x22, 0x28, 0x29, 0x2b, 0x2c, 0x35, 0x36, 0x37, 0x3a}

# the kinds of frames
EMPTY, SLEEP, RECEIVE, SEARCH, READ_SYNC, MEASURE = 0, 1, 2, 9, 0xa, 0xb
UNMODELLED_FRAMES = {3, 4, 5, 6, 7, 8, 0xc, 0xe, 0xf}


class Memory(ctypes.Structure):
    """struct dsp_mem in dspmem.c: the shared memory, with access counts per
    byte address."""
    _fields_ = [("words", ctypes.c_uint32 * (SIZE // 4)),
                ("reads", ctypes.c_uint32 * SIZE), ("writes", ctypes.c_uint32 * SIZE),
                ("first_pc", ctypes.c_uint32 * SIZE),
                ("last_read", ctypes.c_uint32 * SIZE), ("last_write", ctypes.c_uint32 * SIZE),
                ("epoch", ctypes.c_void_p), ("reg_read", ctypes.c_void_p), ("written", ctypes.c_void_p),
                ("looked", ctypes.c_void_p), ("pc_id", ctypes.c_int32)]


class Dsp:
    def __init__(self, machine, cells=None):
        self.m = machine
        self.cells = {} if cells is None else cells
        self.memory = None      # a Memory after use_native()
        self.interrupts = 0
        self.mode = None        # None while it is held in reset, "rom" or "program"
        self.request = 0        # what the ROM saw at +0 last
        self.program = bytearray()      # what the ARM sent it. It is the firmware's: don't publish it
        self.patch = bytearray()
        self.seen = collections.Counter()       # what it was asked for, for the report
        self.reported = []
        self._forget()

    def _forget(self):
        self.era = object()     # what was to happen later is off when this changes
        self._stop_frames()

    def use_native(self, uc, guard, epoch):
        """Map the shared memory with dspmem.c's handlers. guard wraps the
        Python callbacks, and epoch is the count of register writes, by which
        emu.py tells a loop that polls."""
        if not LIB.exists():
            raise SystemExit(f"{LIB.name} not found: run `make` in {LIB.parent} first")
        self._lib = ctypes.CDLL(str(LIB))
        memory = Memory(epoch=epoch, pc_id=arm.UC_ARM_REG_PC)
        memory.reg_read = ctypes.cast(uclib.uc_reg_read, ctypes.c_void_p).value
        call = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.c_uint32)
        self._written = call(guard(self.on_word))
        self._looked = call(guard(lambda place, value: self.m.sample_wait(SHARED + place, value)))
        memory.written = ctypes.cast(self._written, ctypes.c_void_p).value
        memory.looked = ctypes.cast(self._looked, ctypes.c_void_p).value
        self.memory = memory
        self._words = memory.words      # ctypes makes a new array object per access
        user = ctypes.c_void_p(ctypes.addressof(memory))
        err = uclib.uc_mmio_map(uc._uch, SHARED, SIZE, ctypes.cast(self._lib.dsp_mem_read, ctypes.c_void_p), user,
                                ctypes.cast(self._lib.dsp_mem_write, ctypes.c_void_p), user)
        if err:
            raise SystemExit(f"uc_mmio_map failed: error {err}")

    def registers(self):
        words = {} if self.memory else {SHARED + place: lambda value, place=place: self.on_word(place, value)
                                        for place in (0, FRAMES_END)}
        return {}, {**words, INT_CLR: self.on_int_clr}

    def on_word(self, place, value):
        """The ARM wrote one of the two words that the DSP waits for."""
        if place == FRAMES_END:
            self._plan()
        else:
            self.on_request(value)

    def stats(self):
        """Access counts of dspmem.c, as Machine.stats has them: address ->
        [reads, writes, first pc, last write, last read]."""
        p = self.memory
        if not p:
            return {}
        reads, writes = list(p.reads), list(p.writes)
        return {SHARED + at: [reads[at], writes[at], p.first_pc[at], p.last_write[at] if writes[at] else None,
                              p.last_read[at] if reads[at] else None] for at in range(SIZE) if reads[at] or writes[at]}

    # the shared memory, by halfwords

    def word(self, place):
        return self._words[place >> 2] if self.memory else self.m.regs.get(SHARED + (place & ~3), 0)

    def get(self, place):
        return self.word(place) >> (place & 2) * 8 & 0xffff

    def put(self, place, value):
        shift = (place & 2) * 8
        word = self.word(place) & ~(0xffff << shift) | (value & 0xffff) << shift
        if self.memory:
            self._words[place >> 2] = word
        else:
            self.m.regs[SHARED + (place & ~3)] = word

    def words(self, place, count):
        return b"".join(self.get(place + 2 * i).to_bytes(2, "little") for i in range(count))

    def add(self, ring, values):
        """Write the next entry of a ring; False if the ARM has yet to take
        all of the others."""
        place, entries, size = ring
        end = place + entries * size
        at = (self.get(end) + 1) % entries
        if at == self.get(end + 2):
            self.report(f"the ring at +0x{place:x} is full: an entry is lost")
            return False
        for i, value in enumerate(values):
            self.put(place + at * size + 2 * i, value)
        self.put(end, at)
        return True

    # interrupts, reset and time

    def interrupt(self):
        self.m.regs[INT_STS] = self.m.regs.get(INT_STS, 0) | INT_MESSAGE
        self.interrupts += 1
        self.update_line()

    def on_int_clr(self, value):
        self.m.regs[INT_STS] = self.m.regs.get(INT_STS, 0) & ~(value & INT_LINES)
        self.update_line()
        if value & ASK_TAKE and self.mode == "program":
            self.later(TAKE_MS, self.take)
        if value & ASK_STOP:    # the word at +0xfe0; without an answer the ARM goes on after 30 ms
            self.m.unmodelled("the DSP was asked to stop, or to give its memory: no answer")

    def update_line(self):
        self.m.intc.set_line(IRQ_LINE, self.m.regs.get(INT_STS, 0) & INT_LINES)

    def hold(self, held):
        """The reset line."""
        if held:
            self.mode = None
            self._forget()
        elif self.mode is None:
            self.mode = "rom" if self.m.regs.get(START, 0) & START_ROM else "program"
            self.request = 0
            if self.mode == "rom":
                self.program.clear()
                self.patch.clear()
                self.on_request(self.word(0))

    def later(self, ms, function):
        return self.at(self.m.nblocks + int(ms * self.m.blocks_per_ms), function)

    def at(self, block, function):
        """Have function called at a block, unless the DSP is reset before."""
        def call(era=self.era):
            if era is self.era:
                function()
        return self.m.schedule(block - self.m.nblocks, call)

    def note(self, what, values):
        """Told of all that goes by; tools/dspplay.py listens here."""

    def report(self, what):
        """Say, once, what the DSP can't do."""
        if what not in self.reported:
            self.reported.append(what)
            self.m.unmodelled(f"the DSP: {what}")
            print(f"[block {self.m.nblocks}] dsp: {what}")

    def summary(self):
        """Its line in report.txt."""
        did = ", ".join(f"{self.seen[what]} {what}s" for what in ("command", "message", "frame"))
        return f"dsp: {len(self.program) // 2} words of its program, {did}" + "".join(f"; {what}" for what in self.reported)

    # its ROM

    def on_request(self, value):
        if self.mode != "rom":
            return
        new, self.request = value & 0xffff & ~self.request, value & 0xffff
        self.put(ANSWER, self.request & (READY | PIECE | TAKE))
        if new & TAKE:
            place, count = 2 * self.get(PIECE_PLACE), self.get(PIECE_COUNT)
            self.program.extend(bytes(max(0, place + 2 * count - len(self.program))))
            self.program[place:place + 2 * count] = self.words(PIECE_WORDS, count)
            self.later(REPLY_MS, self.interrupt)

    # the program: commands and messages

    def take(self):
        """Takes the commands that wait."""
        place, entries, size = COMMANDS
        end = place + entries * size
        while self.get(end + 2) != self.get(end):
            at = (self.get(end + 2) + 1) % entries
            values = tuple(self.get(place + at * size + 2 * i) for i in range(5))
            self.put(end + 2, at)
            self.seen["command"] += 1
            self.note("command", values)
            self.command(*values)

    def message(self, number, *values):
        values = (number, *values, 0, 0, 0, 0)[:5]
        if self.add(MESSAGES, values):
            self.seen["message"] += 1
            self.note("message", values)
            self.interrupt()

    def command(self, number, a, b, c, d):
        if number == 0x00:                      # a table, or a piece of memory, lies ready
            self.later(TABLE_MS, lambda: self.table(a, b))
        elif number == 0x01:
            self._start_frames()
        elif number == 0x02 and a == 0xff:
            self._stop_frames()
        elif number == 0x1b:
            self._stop_frames()
            self.later(STOP_MS, lambda: self.message(0x00))
        elif number == 0x1f:
            self._break_sleep(c % FRAMES, b & 1)
        elif number in UNANSWERED or number == 0x02:
            self.report(f"command {number:02x} ({a:x} {b:x} {c:x} {d:x}) isn't modelled: it gets no answer")
        elif number not in TAKEN:
            self.report(f"unknown command {number:02x} ({a:x} {b:x} {c:x} {d:x}): it gets no answer")

    def table(self, a, b):
        if a == 0:
            self.patch += self.words(TABLE, b)
        self.message(0x0f, 2 if a == 2 else 1, 1, 1)

    # the frames. The ARM's own numbers say how long one takes: a sleep and a search have the number of their last

    def _start_frames(self):
        if self.origin is None:
            self.origin = self.free = self.m.nblocks
            self._plan()

    def _stop_frames(self):
        """The clock of the frames stands: nothing is due any more."""
        self.origin = None      # the block where the frames began
        self.free = 0           # and from which on the DSP can begin the next one
        self.tick = None        # the event for that
        self.slept_from = None  # the block where the sleep began that it is in
        self.waking = None      # the place of a sleep that it isn't to begin

    def _boundary(self, block):
        """The first start of a frame behind a block."""
        frame = FRAME_MS * self.m.blocks_per_ms
        return self.origin + round((int((block - self.origin) / frame + 1e-4) + 1) * frame)

    def _plan(self):
        """See to it that the next frame is taken when it is due, if there is one."""
        if self.origin is not None and self.tick is None and self.get(FRAMES_AT) != self.get(FRAMES_END):
            event = self.tick = object()
            self.at(max(self._boundary(self.m.nblocks), self.free), lambda: self.tick is event and self._next_frame())

    def _next_frame(self):
        self.tick = self.slept_from = None
        if self.get(FRAMES_AT) == self.get(FRAMES_END):     # taken back meanwhile
            return
        at = (self.get(FRAMES_AT) + 1) % FRAMES
        self.put(FRAMES_AT, at)
        words = [self.get(at * FRAME + 2 * i) for i in range(FRAME // 2)]
        channels = [None if c == NONE else c & 0x3ff
                    for c in words[6:10] + [self.get(MORE + 6 * at + 2 * i) for i in range(3)]]
        self.seen["frame"] += 1
        self.note("frame", (at, *words[:6], *channels))
        self.frame(at, words, channels)
        if words[0] & 0x8000:
            self.message(0x04, words[0] >> 9 & 0x3f)
        self._plan()

    def _lasts(self, frames):
        """The frame that begins now takes the time of so many."""
        self.free = self.m.nblocks + round(max(frames, 1) * FRAME_MS * self.m.blocks_per_ms)

    def frame(self, at, words, channels):
        kind, count, cell, number = words[0] & 0x1f, words[3] & 0xfff, words[10] >> 10, words[1] >> 9 << 16 | words[2]
        if kind == SLEEP:
            if self.waking == at:       # it was told not to: one frame has gone by
                self.waking = None
                self.message(0x0a, count, 1, 1)
            else:
                self.slept_from = self.m.nblocks
                self._lasts(count)
        elif kind == MEASURE:
            for channel in channels:
                if channel is not None:
                    level = self.cells[channel].level if channel in self.cells else NOISE
                    if self.add(LEVELS, (channel, level, 0, 1)):
                        self.note("level", (channel, level, 1))
            self.message(0x05)
        elif kind in (SEARCH, READ_SYNC):
            frames = max(count, 1) if kind == SEARCH else 1
            self._lasts(frames)
            result = self._heard(cell, channels[0], words[4] & 0xff, number)
            if frames == 1:
                result()
            else:
                self.at(self.m.nblocks + round((frames - 1) * FRAME_MS * self.m.blocks_per_ms), self._unless_stopped(result))
        elif kind == RECEIVE:
            if words[1] & 3 == 3:       # the last burst of a block
                here = self.cells.get(channels[0])
                kind = words[1] >> 4 & 15
                self.block(kind, number, cell, 0, here.block(kind, number) if here else None)
        elif kind in UNMODELLED_FRAMES:
            self.report(f"a frame of the kind {kind:x} isn't modelled: it goes by")
        elif kind != EMPTY:
            self.report(f"a frame of the unknown kind {kind:x} goes by")

    def _unless_stopped(self, function):
        origin = self.origin

        def call():
            if self.origin == origin:
                function()
        return call

    def _heard(self, cell, channel, before, number):
        """The end of a search: the synchronisation burst, or that there was none."""
        def end():
            here = self.cells.get(channel)
            burst = here.sync(number) if here else None
            if burst is None:
                self.message(0x08, cell)
            else:
                self.block(1, number, cell, before, burst)
        return end

    def block(self, kind, number, cell, before, data):
        """A received block; without data a broken one."""
        broken, data = int(data is None), (data or b"").ljust(54, b"\0")
        head = kind, broken, number & 0xffff, cell << 8 | number >> 16, 0, 0, 0, 0, before
        if self.add(BLOCKS, [*head, *(data[i] << 8 | data[i + 1] for i in range(0, 54, 2))]):
            self.note("block", (kind, broken, number, cell))
            self.message(0x01)

    def _break_sleep(self, place, ahead):
        """The command 1f: end the sleep of the frame at a place, or, when the
        DSP has yet to come to it, don't begin it (0x0402e77e). The answer is how
        long it was to be and was, by which the ARM corrects the number of the
        next frame (0x0402e6be), and comes with a frame's start, so that there is
        time to queue that one."""
        planned = self.get(place * FRAME + 6) & 0xfff
        if self.origin is None:         # the frames stand, so none goes by
            self.message(0x0a, planned, 0, ahead)
        elif ahead and self.get(FRAMES_AT) != place:
            self.waking = place
        elif self.slept_from is None or self.get(FRAMES_AT) != place:       # it was over before the command came
            self.message(0x0a, planned, planned, ahead)
        else:
            now = self._boundary(self.m.nblocks)
            slept = min(round((now - self.slept_from) / (FRAME_MS * self.m.blocks_per_ms)) + 1, planned)
            self.tick, self.slept_from = None, None
            self.free = self._boundary(now)
            self.at(now, self._unless_stopped(lambda: self.message(0x0a, planned, slept, ahead)))
            self._plan()
