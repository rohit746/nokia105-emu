"""The DSP, the GSM baseband core, as the ARM sees it: its program isn't run
here, but it takes the ARM's upload and commands and answers them, as far as
layer 1 needs to live on a cell and to have a call there. docs/DSP.md has all of
what the two say to each other, and how sure that is.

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
cell (cell.py has whole ones) is an object with
  level                       how loud it is, in sixteenths of a dB over -110 dBm
  time                        how much later than another cell's its frames begin, in quarter bits
  frame(ticks)                the number of its frame, so many frames after the phone was switched on
  sync(frame)                 the 4 bytes of the synchronisation burst in one of its frames, or None
  downlink(frame, slot)       (the 23 bytes of the block whose last burst is in that frame, the cipher it was
                              sent with), or None when nothing is there. On a traffic channel it may be the 33 bytes
                              of a frame of speech (speech.py)
  uplink(frame, data, cipher, slot)
                              takes the block whose last burst the phone sent in that frame
  access(frame, byte, colours, slot)
                              takes an access burst
A cipher is None or (algorithm, key). None is computed: a block that comes with
another cipher than the phone has turned on is a broken one.

The memory is in dspmem.c but in a run that traces or that Python sees whole
(use_native); then it is in machine.regs like other registers.

No command has an answer for an error, and a message the ARM doesn't know stops
the phone. So what the DSP doesn't know, or knows but can't answer, is said in
the log, in unmodelled.log and in the report, and the ARM hears nothing.
"""
import collections
import ctypes
import sys
from array import array
from pathlib import Path

import unicorn.arm_const as arm
from unicorn.unicorn_py3.unicorn import uclib

from speech import SAMPLES, SILENCE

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
SENDS = 0x240, 4, 62
SEND_BYTES = 8                  # where the bytes of a block to send begin
FRAMES, FRAME, FRAMES_END, FRAMES_AT, MORE = 26, 0x16, 0x23c, 0x23e, 0xeea
TABLE = 0x6f6                   # where a table or a piece of the patch lies
# 20 ms of speech each way, when it goes through the ARM: where the DSP puts it, where the ARM puts it back, and
# how often it did (0x0402f50c, 0x0402f4ee)
SPEECH_UP, SPEECH_DOWN = (0x836, 0x6f6, 0xbf6), (0xab6, 0x976, 0xbfa)

REPLY_MS = 1                    # until a piece of the program is taken
TAKE_MS, TABLE_MS, STOP_MS = 0.1, 2, 1      # until a command is taken, and until some are answered
FRAME_MS = 120 / 26             # 3GPP TS 45.002, 4.3.1
PIECE_MS = 20                   # of speech
# the two tones of a key, by its row and its column of four: ITU-T Q.23
KEY_TONES = [(row, column) for row in (697, 770, 852, 941) for column in (1209, 1336, 1477, 1633)]
NONE = 0x3ff                    # no channel, in the 10 bits below its gain
NOISE = 5 << 4                  # the level where nobody sends, in sixteenths of a dB over -110 dBm

# commands that nothing is waited for: the DSP takes them, and what they set has no use here
TAKEN = {0x07, 0x08, 0x09, 0x0a, 0x0d, 0x10, 0x1a, 0x1d, 0x21, 0x25, 0x26, 0x27,
         0x2d, 0x2e, 0x2f, 0x33, 0x34, 0x38, 0x39, 0x3b, 0x40}
# and those that want something the DSP can't do here: a test loop, the player and the recorder, calibration
UNANSWERED = {0x0c, 0x11, 0x13, 0x1c, 0x22, 0x28, 0x29, 0x2b, 0x2c, 0x35, 0x36, 0x3a}

# the kinds of frames
EMPTY, SLEEP, RECEIVE, RECEIVE_AND_SEND, TRAFFIC, SEND, ACCESS, ACCESS_AND_RECEIVE, ACCESS_TRAFFIC = range(9)
SEARCH, READ_SYNC, MEASURE, SEARCH_IDLE, SEARCH_ON = 9, 0xa, 0xb, 0xc, 0xd
UNMODELLED_FRAMES = {ACCESS_TRAFFIC, 0xe, 0xf}      # but for the access burst in the kind 8
RECEIVES, SENDS_BLOCK = {RECEIVE, RECEIVE_AND_SEND, TRAFFIC, ACCESS_AND_RECEIVE}, {RECEIVE_AND_SEND, TRAFFIC, SEND}
ACCESSES = {ACCESS, ACCESS_AND_RECEIVE, ACCESS_TRAFFIC}
# where a frame gives the channel to send on, it isn't one to measure. That it receives on is one: layer 1 leaves
# its own cell out where it chooses what else to measure (0x04055466)
MEASURED = {MEASURE, RECEIVE, RECEIVE_AND_SEND, TRAFFIC, SEND, ACCESS_AND_RECEIVE}
SENDS_ON = {RECEIVE_AND_SEND, TRAFFIC, SEND, ACCESS, ACCESS_AND_RECEIVE, ACCESS_TRAFFIC}
NEW_CIPHER, PERIOD_ENDS, NEW_MODE = 1 << 8, 1 << 15, 1 << 12    # of a frame's halfwords 1, 4 and 4
CHANNEL_MODE, FULL_RATE, OTHER_SPEECH = 0x3e8, 1, {2, 4, 5, 6}  # what a traffic channel carries (0x04057b18)
BLOCK_ACCESS = 0                # the kind of a block to send that is an access burst
FAST, FAST_BYTES = 4, 23        # the type of a received one that came in place of speech, and its size
OWN_BLOCKS, PAGING, SPEECH = {2, 3, 5}, 9, 2    # types of received blocks: speech, slow and SDCCH, of the phone's own channel


def slot_of(words):
    """The time slot in a frame's halfwords."""
    return words[3] >> 8 & 7


class Memory(ctypes.Structure):
    """struct dsp_mem in dspmem.c: the shared memory, with access counts per
    byte address."""
    _fields_ = [("words", ctypes.c_uint32 * (SIZE // 4)),
                ("reads", ctypes.c_uint32 * SIZE), ("writes", ctypes.c_uint32 * SIZE),
                ("first_pc", ctypes.c_uint32 * SIZE),
                ("last_read", ctypes.c_uint32 * SIZE), ("last_write", ctypes.c_uint32 * SIZE),
                ("epoch", ctypes.c_void_p), ("reg_read", ctypes.c_void_p), ("written", ctypes.c_void_p),
                ("looked", ctypes.c_void_p), ("pc_id", ctypes.c_int32),
                ("watch_from", ctypes.c_uint32), ("watch_to", ctypes.c_uint32), ("watched", ctypes.c_void_p)]


class Dsp:
    def __init__(self, machine, cells=None):
        self.m = machine
        self.cells = {} if cells is None else cells
        self.memory = None      # a Memory after use_native()
        self.watched, self.saw = range(0), None         # see watch()
        self.interrupts = 0
        self.mode = None        # None while it is held in reset, "rom" or "program"
        self.request = 0        # what the ROM saw at +0 last
        self.program = bytearray()      # what the ARM sent it. It is the firmware's: don't publish it
        self.patch = bytearray()
        self.seen = collections.Counter()       # what it was asked for, for the report
        self.reported = []
        self.speech = None      # what makes speech of the frames of a call, and frames of it: speech.Phone
        self.own = None         # the channel of the cell that the phone lives by: paging, or a connection
        self._forget()

    def _forget(self):
        self.era = object()     # what was to happen later is off when this changes
        self.sends = {}         # kind -> the bytes of the block to send next
        self.sending = {}       # and of the one whose first bursts were sent
        self.cipher_wanted, self.key, self.cipher = None, bytes(8), None
        self.carries = 0        # what the traffic channel carries
        self.speaks = False, False      # whether speech goes to the earpiece, and from the microphone
        self.muted = False      # whether the network gets silence for what the microphone hears
        self.by_arm = False     # whether it goes through the ARM on its way
        self.given = [0, 0]     # how many pieces that has given back, by way
        self.piece = None       # the event for the next 20 ms of it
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
        self._watched = call(guard(lambda place, value: self.saw(SHARED + place, value)))
        memory.written = ctypes.cast(self._written, ctypes.c_void_p).value
        memory.looked = ctypes.cast(self._looked, ctypes.c_void_p).value
        memory.watched = ctypes.cast(self._watched, ctypes.c_void_p).value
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
        if SHARED + place in self.watched:
            self.saw(SHARED + place, value & 0xffff)

    def watch(self, addresses, saw):
        """Have saw(address, value) called at each write to a range of addresses: the DSP's,
        and with use_native the ARM's too, which come to Machine._mmio_write otherwise."""
        self.watched, self.saw = addresses, saw
        if self.memory:
            self.memory.watch_from, self.memory.watch_to = (addresses.start - SHARED, addresses.stop - SHARED) if addresses else (0, 0)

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
        slept = [f"it slept {self.seen['sleep']} times for want of frames"] * bool(self.seen["sleep"])
        return "; ".join([f"dsp: {len(self.program) // 2} words of its program, {did}", *slept, *self.reported])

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
        elif number == 0x03:
            self.serving = a
        elif number == 0x02 and a == 0xff:
            self._stop_frames()
        elif number == 0x02:
            self._drop_frames(a)
        elif number == 0x04:
            self._take_blocks()
        elif number == 0x05:
            self.cipher_wanted = b + 1 if a else None     # 0 is A5/1
        elif number == 0x06:
            self._speak(bool(a), bool(b))
            if c:
                self.later(STOP_MS, lambda: self.message(0x31))
        elif number == 0x0b:
            if self.speech:
                self.speech.tone(KEY_TONES[a & 15], c)
        elif number == 0x14:
            self.muted = bool(a)
        elif number == 0x0f:
            if self.speech:
                self.speech.tone([value for value in (a, b, c) if value], d)
        elif number == 0x12:
            if self.speech:
                self.speech.tone()
        elif number == 0x37:
            self.by_arm = bool(a)
            self.given = [self.get(way[2]) for way in (SPEECH_UP, SPEECH_DOWN)]
        elif number == 0x1e:
            self.key = b"".join(value.to_bytes(2, "big") for value in (a, b, c, d))
        elif number == 0x1b:
            self._stop_frames()
            self.later(STOP_MS, lambda: self.message(0x00))
        elif number == 0x1f:
            self._break_sleep(c % FRAMES, b & 1)
        elif number in UNANSWERED:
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
            self.begun = round(self.origin / (FRAME_MS * self.m.blocks_per_ms))
            self._plan()
        elif self.overslept:
            self.overslept = False
            self._plan()

    def ticks(self):
        """How many frames ago the phone was switched on: the time that cells know."""
        return self.begun + round((self.m.nblocks - self.origin) / (FRAME_MS * self.m.blocks_per_ms))

    def _drop_frames(self, sims):
        """The command 02 for some SIMs: what was queued for no other becomes empty
        frames. Their marks stay, as layer 1 goes on with the other's (0x04051542)."""
        self.serving = None
        at, end = self.get(FRAMES_AT), self.get(FRAMES_END)
        while at != end:
            at = (at + 1) % FRAMES
            its = self.get(at * FRAME + 0x14) & 0xff
            if its and not its & ~sims and self.get(at * FRAME) & 0x1f != SLEEP:
                self.put(at * FRAME, self.get(at * FRAME) & ~0x1f)

    def _stop_frames(self):
        """The clock of the frames stands: nothing is due any more."""
        self.origin = None      # the block where the frames began
        self.free = 0           # and from which on the DSP can begin the next one
        self.tick = None        # the event for that
        self.slept_from = None  # the block where the sleep began that it is in
        self.waking = None      # the place of a sleep that it isn't to begin
        self.serving = None     # the place of the cell that the phone camps on
        self.overslept = False  # it had nothing to do for four frames, and waits for the ARM's word

    def _boundary(self, block):
        """The first start of a frame behind a block."""
        frame = FRAME_MS * self.m.blocks_per_ms
        return self.origin + round((int((block - self.origin) / frame + 1e-4) + 1) * frame)

    def _plan(self):
        """See to it that the next frame is taken when it is due, if there is one.
        On a cell there has to be one, or the phone's numbers fall behind the cell's."""
        if self.origin is None or self.tick is not None or self.overslept:
            return
        if self.get(FRAMES_AT) == self.get(FRAMES_END) and self.serving is None:
            return
        event = self.tick = object()
        self.at(max(self._boundary(self.m.nblocks), self.free), lambda: self.tick is event and self._next_frame())

    def _oversleep(self):
        """No frame lay ready: the DSP sleeps for four. Then it says so, in the
        last of them, and the ARM drops what it queued too late, goes on four
        frames further and lets it begin again (0x0402e9d8, 0x040548c8)."""
        self.overslept = True
        self._lasts(4)
        self.seen["sleep"] += 1
        self.at(self.m.nblocks + round(3 * FRAME_MS * self.m.blocks_per_ms),
                self._unless_stopped(lambda: self.overslept and self.message(0x1a)))

    def _next_frame(self):
        self.tick = self.slept_from = None
        if self.get(FRAMES_AT) == self.get(FRAMES_END):     # taken back meanwhile, or never there
            if self.serving is not None:
                self._oversleep()
            return
        at = (self.get(FRAMES_AT) + 1) % FRAMES
        self.put(FRAMES_AT, at)
        words = [self.get(at * FRAME + 2 * i) for i in range(FRAME // 2)]
        channels = [None if c & NONE == NONE else c & 0x3ff
                    for c in words[6:10] + [self.get(MORE + 6 * at + 2 * i) for i in range(3)]]
        self.seen["frame"] += 1
        self.note("frame", (at, *words[:6], *channels))
        self.frame(at, words, channels)
        said = ()
        if words[0] & 0x1f in ACCESSES:
            said = self._access(words, channels[1], (words[1] >> 9) << 16 | words[2])
        if words[0] & 0x8000:
            self.message(0x04, words[0] >> 9 & 0x3f, *said)
        self._plan()

    def _lasts(self, frames):
        """The frame that begins now takes the time of so many."""
        self.free = self.m.nblocks + round(max(frames, 1) * FRAME_MS * self.m.blocks_per_ms)

    def frame(self, at, words, channels):
        kind, count, cell, number = words[0] & 0x1f, words[3] & 0xfff, words[10] >> 10, (words[1] >> 9) << 16 | words[2]
        if words[1] & NEW_CIPHER:
            self.cipher = None if self.cipher_wanted is None else (self.cipher_wanted, self.key)
        if words[4] & NEW_MODE:
            self.carries = self.get(CHANNEL_MODE)
            if self.carries in OTHER_SPEECH:
                self.report(f"speech of the kind {self.carries} isn't modelled: nothing is heard")
            elif self.speech:
                self.speech.begin()
        if kind == SLEEP:
            if self.waking == at:       # it was told not to: one frame has gone by
                self.waking = None
                self.message(0x0a, count, 1, 1)
            else:
                self.slept_from = self.m.nblocks
                self._lasts(count)
        elif kind in (SEARCH, READ_SYNC):
            frames = max(count, 1) if kind == SEARCH else 1
            self._lasts(frames)
            result = self._heard(cell, channels[0], words[4] & 0xff, number, frames if kind == SEARCH else 0)
            if frames == 1:
                result()
            else:
                self.at(self.m.nblocks + round((frames - 1) * FRAME_MS * self.m.blocks_per_ms), self._unless_stopped(result))
        elif kind in (SEARCH_IDLE, SEARCH_ON):
            self._heard(cell, channels[0], words[4] & 0xff, number, 0, quiet=True)()
        elif kind in UNMODELLED_FRAMES:
            self.report(f"a frame of the kind {kind:x} isn't modelled: it goes by")
        elif kind not in MEASURED and kind not in (EMPTY, ACCESS):
            self.report(f"a frame of the unknown kind {kind:x} goes by")
        if kind in RECEIVES and words[1] & 3 == 3:      # the last burst of a block
            self._received(words, channels[0], cell, number)
        if kind in SENDS_BLOCK:
            self._send(words, channels[1], kind == TRAFFIC)
        if kind in MEASURED:
            self._measure(kind, channels if kind not in SENDS_ON else channels[:1] + channels[2:])
        if words[4] & PERIOD_ENDS:
            here = self.cells.get(self.own)
            level = max(0, min(63, here.level >> 4)) if here else 0
            self.message(0x03, level, level, *(0, 0) if here else (7, 7))

    def _received(self, words, channel, cell, number):
        """The block that a cell sent in the last four frames."""
        here, kind = self.cells.get(channel), words[1] >> 4 & 15
        came = here.downlink(here.frame(self.ticks()), slot_of(words)) if here else None
        data, cipher = came or (None, None)
        if kind in OWN_BLOCKS and cipher != self.cipher:
            data = None
        if kind in OWN_BLOCKS or kind == PAGING:
            self.own = channel
        if kind == SPEECH:
            if data is None or len(data) != FAST_BYTES:
                if self.speech and any(self.speaks) and self.carries == FULL_RATE:
                    self.speech.hear(data)
                return
            kind = FAST
        self.block(kind, number, cell, 0, data, sims=words[10] & 3 if kind == PAGING else 0)

    def _measure(self, kind, channels):
        found = [channel for channel in channels if channel is not None]
        for channel in found:
            level = self.cells[channel].level if channel in self.cells else NOISE
            if self.add(LEVELS, (channel, level, 0, 1)):
                self.note("level", (channel, level, 1))
        if found or kind == MEASURE:
            self.message(0x05)

    # what the phone sends

    def _take_blocks(self):
        """The blocks that lie in their ring, for the command 04."""
        place, entries, size = SENDS
        end = place + entries * size
        while self.get(end + 2) != self.get(end):
            at = (self.get(end + 2) + 1) % entries
            begin = place + at * size
            data = b"".join(self.get(begin + SEND_BYTES + 2 * i).to_bytes(2, "big") for i in range(27))
            self.put(end + 2, at)
            self.sends[self.get(begin)] = data[:4 if self.get(begin) == BLOCK_ACCESS else 23]

    def _send(self, words, channel, traffic):
        """A burst of a block: with the last one the cell has it. A traffic channel
        has speech when no block lies ready."""
        which, burst, here = words[3] >> 12, words[1] >> 2 & 3, self.cells.get(channel)
        if burst == 0:
            self.sending[which] = self.sends.pop(which, None)
        elif burst == 3:
            data = self.sending.pop(which, None)
            if data is not None:
                self.note("sent", (which, len(data)))
            elif traffic and self.speech and self.carries == FULL_RATE:
                data = self.speech.say()
            if data is not None and here:
                here.uplink(here.frame(self.ticks()), data, self.cipher, slot_of(words))

    def _access(self, words, channel, number):
        """An access burst. The mark that says so carries the burst's byte and its
        frame, which has to be the one that layer 1 asked for (0x0404840e)."""
        data, here = self.sends.get(BLOCK_ACCESS, bytes(4)), self.cells.get(channel)
        self.note("access", (data[3], number))
        if here:
            here.access(here.frame(self.ticks()), data[3], data[1], slot_of(words))
        return data[3], number >> 16, number & 0xffff

    # speech, past the frames

    def _speak(self, down, up):
        """The command 06. While speech is on, 20 ms of it go by at a time."""
        self.speaks = down, up
        if not (down or up):
            self.piece = None
        elif self.piece is None and self.speech:
            self._pieces(self.m.nblocks)

    def _pieces(self, block):
        """At a block, and every 20 ms from there."""
        event = self.piece = object()

        def go():
            if self.piece is event:
                self._pieces(block + PIECE_MS * self.m.blocks_per_ms)
                self._next_piece()
        self.at(block, go)

    def _next_piece(self):
        said = self.speech.next_said() if self.speaks[1] and not self.muted else SILENCE
        heard = self.speech.next_heard() if self.speaks[0] else SILENCE
        if self.by_arm:                 # what comes out is 20 ms older: what the ARM made of the last piece
            back = [self._given_back(n, way) for n, way in enumerate((SPEECH_UP, SPEECH_DOWN))]
            for way, samples in ((SPEECH_UP, said), (SPEECH_DOWN, heard)):
                for i, sample in enumerate(samples):
                    self.put(way[0] + 2 * i, sample)
            for ms in (0, PIECE_MS / 2):        # it takes them with every second one
                self.later(ms, lambda: self.by_arm and self.message(0x14))
            said, heard = back
        if said:
            self.speech.said.append(said)
        if heard:
            self.speech.play(heard)

    def _given_back(self, n, way):
        """The piece that the ARM gave back, or None when it wasn't in time."""
        _, place, count = way
        if self.get(count) == self.given[n]:
            self.seen["late piece"] += 1
            return None
        self.given[n] = self.get(count)
        return array("h", self.words(place, SAMPLES))

    def _unless_stopped(self, function):
        origin = self.origin

        def call():
            if self.origin == origin:
                function()
        return call

    def _heard(self, cell, channel, before, number, frames, quiet=False):
        """The end of a search: the synchronisation burst, or that there was none.
        It comes behind a frequency burst, which has to be heard first, so in so
        many frames from the second one on. Without a search it is in this frame.
        quiet: the search goes on in another idle frame of a call, up to the 13th (0x04057fd2)."""
        first = self.ticks()

        def end():
            here = self.cells.get(channel)
            for n in range(1, frames) if frames else [0]:
                burst = here.sync(here.frame(first + n)) if here else None
                if burst:
                    self.block(1, number, cell, before, burst, search=frames << 8 | n + 1 if frames else 0,
                               time=self._time_of(here))
                    return
            if not quiet:
                self.message(0x08, cell)
        return end

    def _time_of(self, cell):
        """How much later a cell's frames begin than those that the phone lives by, in quarter bits."""
        serving = self.cells.get(self.own)
        return (cell.time - (serving.time if serving else 0)) & 0xffff

    def block(self, kind, number, cell, before, data, search=0, sims=0, time=0):
        """A received block; without data a broken one. search: for a burst that was
        searched, for how many frames, and in which of them it came, from 1. sims:
        whose paging block it is (0x04049c56). time: see _time_of. No bit is ever wrong."""
        broken, data = int(data is None), (data or b"").ljust(54, b"\0")
        head = kind, broken, number & 0xffff, cell << 8 | number >> 16, search, sims << 12, 0, time, before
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
