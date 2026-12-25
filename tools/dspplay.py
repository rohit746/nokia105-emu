#!/usr/bin/env python3
"""Sessions between the firmware and a DSP that this tool plays, to see what
layer 1 needs of a DSP (docs/DSP.md).

usage: .venv/bin/python -I tools/dspplay.py run SESSION [--without ANSWER] [--ms N]
       .venv/bin/python -I tools/dspplay.py capture      write tests/sessions/
       .venv/bin/python -I tools/dspplay.py check        compare those files, and the places that the
                                                         sessions touch, with the runs and the code

The phone keeps dsp.py, which answers only while the DSP starts. Here Player
answers in its place, in memory that the emulator has anyway: it takes the
commands from their ring, says that the tables came, works off a frame every
4.6 ms, measures no signal but on the channels it is told of, and finds the cells
it is told of. It decodes nothing and knows no real cell. So what the firmware
does with an answer is observed, and that a real DSP gives the same one isn't.

  stub      the phone as it is: it waits for the first answer
  search    no cell anywhere: both power sweeps, and the search for a cell on the first channel
  cell      one cell, made up: its synchronisation burst is found and its system information is read;
            its file begins when the second sweep is reported, as all before goes as in "search"

--without leaves one kind of answer out: tables, slept, stopped, frames, wanted,
levels, measured or search.

A line of a session's file is the time in ms, what it is, and numbers in hexadecimal:

  command   the number and the four halfwords behind it, from the ring at +0x33c
  message   the same, from the ring at +0x390
  frame     the place in the ring at +0x000, the frame's first six halfwords, and the
            channels in it without their gains, "-" where there is none
  level     channel, level, and how the measurement went, from the ring at +0x5c0
  block     the type, whether it is broken, the frame, and the cell, from the ring at +0x40c
  state     layer 1's state, from now on
  signal    a signal of layer 1's, of T_P_RRA's or for T_P_RRC, by its number

None of it holds anything of the DSP's program or of the tables the firmware
gives it: a command says only how many words lie ready.
"""
import argparse
import concurrent.futures
import contextlib
import io
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import emu  # noqa: E402
import ledger  # noqa: E402
import options  # noqa: E402
from unicorn import UC_HOOK_CODE  # noqa: E402
from unicorn import arm_const as arm  # noqa: E402

FOLDER = ROOT / "tests" / "sessions"
SHARED, DSP_IRQ = 0x30000000, 0x8b000160
SIGNAL_SEND, STATE_SET = 0x00019340, 0x0402d36a
RTC = "2026-10-29T09:00:05"
MS = options.BLOCKS_PER_MS
FRAME_MS = 4.615
FRAMES, FRAME, FRAMES_END, FRAMES_AT, MORE = 26, 0x16, 0x23c, 0x23e, 0xeea
COMMANDS, MESSAGES, BLOCKS, LEVELS = (0x33c, 8, 10), (0x390, 8, 10), (0x40c, 6, 72), (0x5c0, 30, 8)    # place, entries, bytes
RUNS = 0xfde                    # 0x0402f428 writes 0xffff there before the DSP starts with its program
NONE = 0xffff
WEAK, STRONG = 5 << 4, 60 << 4  # levels, in sixteenths of a dB over -110 dBm
CELL = 20, 5                    # the channel and the code of the cell in the session "cell"
WITHOUT = "tables", "slept", "stopped", "frames", "wanted", "levels", "measured", "search"


def sync_burst(code, frame):
    """The bytes of a synchronisation burst, as 0x0405767e takes them apart."""
    t1, t2, t3 = frame // 1326, frame % 26, (frame % 51 - 1) // 10
    return bytes([code << 2 | t1 >> 9 & 3, t1 >> 1 & 0xff, (t1 & 1) << 7 | t2 << 2 | t3 >> 1 & 3, t3 & 1])


class Player:
    """What the DSP does with the shared memory. get(place) and put(place,
    value) are its halfwords, later(ms, function) calls one then, interrupt()
    raises the DSP's line, and note(what, numbers) is told what goes by."""

    def __init__(self, get, put, later, interrupt, note, cells=(), without=()):
        self.get, self.put, self.later, self.interrupt, self.note = get, put, later, interrupt, note
        self.cells, self.without = dict(cells), set(without)
        self.turn = 0           # counts the starts of the frames, so that an old one ends

    # the rings: the number written, or read, last is behind the entries

    def add(self, ring, values):
        place, entries, size = ring
        at = (self.get(place + entries * size) + 1) % entries
        for i, value in enumerate(values):
            self.put(place + at * size + 2 * i, value)
        self.put(place + entries * size, at)

    def message(self, number, *values):
        values = (number, *values, 0, 0, 0, 0)[:5]
        self.add(MESSAGES, values)
        self.note("message", values)
        self.interrupt()

    def take(self):
        """The ARM's interrupt: takes the commands that wait."""
        place, entries, size = COMMANDS
        end = place + entries * size
        while self.get(end + 2) != self.get(end):
            at = (self.get(end + 2) + 1) % entries
            values = tuple(self.get(place + at * size + 2 * i) for i in range(5))
            self.put(end + 2, at)
            self.note("command", values)
            self.command(*values)

    def command(self, number, a, b, c, d):
        number &= 0xff
        if number == 0x00 and "tables" not in self.without:         # a table, or a piece of memory, lies ready
            self.later(2, lambda: self.message(0x0f, 2 if a == 2 else 1, 1, 1))
        elif number == 0x01:
            self.start()
        elif number == 0x02:
            self.turn += 1
        elif number == 0x1b and "stopped" not in self.without:
            self.later(1, lambda: self.message(0x00))
        elif number == 0x1f:                                        # don't sleep: how long it was to be, and was
            self.turn += 1
            planned = self.get(c % FRAMES * FRAME + 6) & 0xfff
            if "slept" not in self.without:
                self.later(5, lambda: (self.message(0x0a, planned, 2, b & 1), self.start()))

    # the frames

    def start(self):
        self.turn += 1
        if "frames" not in self.without:
            self.later(FRAME_MS, lambda turn=self.turn: self.next_frame(turn))

    def next_frame(self, turn):
        if turn != self.turn:
            return
        at = self.get(FRAMES_AT)
        if at != self.get(FRAMES_END):
            at = (at + 1) % FRAMES
            self.put(FRAMES_AT, at)
            words = [self.get(at * FRAME + 2 * i) for i in range(FRAME // 2)]
            self.frame(at, words, words[6:10] + [self.get(MORE + 6 * at + 2 * i) for i in range(3)])
        self.later(FRAME_MS, lambda: self.next_frame(turn))

    def frame(self, at, words, channels):
        kind, cell, number = words[0] & 0x1f, words[10] >> 10, words[1] >> 9 << 16 | words[2]
        channels = [None if c == NONE else c & 0x3ff for c in channels]
        self.note("frame", (at, *words[:6], *channels))
        if kind == 0xb and "levels" not in self.without:
            for channel in channels:
                if channel is not None:
                    values = channel, STRONG if channel in self.cells else WEAK, 0, 1
                    self.add(LEVELS, values)
                    self.note("level", (values[0], values[1], values[3]))
            if "measured" not in self.without:
                self.message(0x05)
        elif kind == 9 and channels[0] in self.cells:
            there = number - number % 51 + 11               # the second of the cell's five such bursts
            self.block(1, number, cell, words[4] & 0xff, sync_burst(self.cells[channels[0]], there))
        elif kind == 9 and "search" not in self.without:
            self.message(0x08, cell)
        elif kind == 2 and words[1] & 3 == 3:                       # the last burst of a block: an empty one
            self.block(words[1] >> 4 & 15, number, cell, 0, bytes([0x55, 0x06, 0x1b]))
        if words[0] & 0x8000 and "wanted" not in self.without:
            self.message(0x04, words[0] >> 9 & 0x3f)

    def block(self, kind, frame, cell, before, data):
        data = data.ljust(54, b"\0")
        head = kind, 0, frame & 0xffff, cell << 8 | frame >> 16, 0, 0, 0, 0, before
        self.add(BLOCKS, [*head, *(data[i] << 8 | data[i + 1] for i in range(0, 54, 2))])
        self.note("block", (kind, 0, frame, cell))
        self.message(0x01)


class Session(emu.Machine):
    """The phone with such a DSP; without cells=None it has only dsp.py."""

    def __init__(self, args, cells=None, without=(), until=None):
        args.trace_limit, args.trace_after = 1, 1 << 62     # so that every access comes through Python
        super().__init__(args)
        self.lines, self.touched, self.until = [], set(), until
        self.player = Player(self.halfword, self.set_halfword, lambda ms, f: self.schedule(int(ms * MS), f),
                             self.dsp.raise_booted, self.note, cells or (), without)
        self.plays = cells is not None
        for address, function in ((SIGNAL_SEND, self.signal), (STATE_SET, self.state)):
            self.uc.hook_add(UC_HOOK_CODE, self._guard(function), begin=address, end=address)

    def halfword(self, place):
        return self.regs.get(SHARED + (place & ~3), 0) >> (place & 2) * 8 & 0xffff

    def set_halfword(self, place, value):
        word, shift = SHARED + (place & ~3), (place & 2) * 8
        self.regs[word] = self.regs.get(word, 0) & ~(0xffff << shift) | (value & 0xffff) << shift

    def note(self, what, values):
        self.lines.append((f"{self.nblocks / MS:.2f}", what, *("-" if v is None else f"{v:x}" for v in values)))
        if self.until and self.until(self.lines):
            self.stop_reason = "the session's end"
            self.uc.emu_stop()

    def signal(self, uc, address, size, _):
        number = int.from_bytes(uc.mem_read(self.reg(arm.UC_ARM_REG_R0), 2), "little")
        if number >> 8 in (0x0c, 0x12, 0x1e):
            self.note("signal", (number,))

    def state(self, uc, address, size, _):
        self.note("state", (self.reg(arm.UC_ARM_REG_R0),))

    def _mmio_read(self, uc, offset, size, base):
        if base == SHARED and offset < 0x2000:
            self.touched.add((self._pc(), "R", base + offset))
        return super()._mmio_read(uc, offset, size, base)

    def _mmio_write(self, uc, offset, size, value, base):
        if base == SHARED and offset < 0x2000:
            self.touched.add((self._pc(), "W", base + offset))
        super()._mmio_write(uc, offset, size, value, base)
        if base + offset == DSP_IRQ and value & 1:
            if self.halfword(RUNS) == NONE:             # before, it is the upload's
                if self.plays:
                    self.schedule(MS // 10, self.player.take)
                else:
                    self.untaken()

    def untaken(self):
        """What lies in the ring of the commands, which dsp.py never takes."""
        place, _, size = COMMANDS
        at = self.halfword(0x38c)
        self.note("command", tuple(self.halfword(place + at * size + 2 * i) for i in range(5)))


def found(signal, times=1):
    """Whether a session has had a signal so often: its end."""
    return lambda lines: lines[-1][1:3] == ("signal", signal) and sum(x[1:3] == ("signal", signal) for x in lines) == times


# the cells there are, when the session ends, and after how many ms at the latest
SESSIONS = {"stub": (None, None, 12_000), "search": ({}, found("1e19"), 6_000), "cell": (dict([CELL]), found("1e16"), 6_000)}


SKIPPED = {"cell": ("signal", "1e13")}      # what a file begins with


def play(name, without=(), ms=None):
    """(the lines of a session, the places it touched, why it ended)"""
    cells, until, limit = SESSIONS[name]
    with tempfile.TemporaryDirectory() as out, contextlib.redirect_stdout(io.StringIO()):
        machine = Session(options.parse_args(["--rtc-time", RTC, "--out", out, "--max-blocks", str((ms or limit) * MS)]),
                          cells, without, None if ms else until)
        machine.run()
    if machine.failed:
        raise SystemExit(f"{name}: the emulator failed: {machine.stop_reason}")
    return machine.lines, machine.touched, machine.stop_reason


def every():
    with concurrent.futures.ProcessPoolExecutor(max_workers=len(SESSIONS)) as pool:
        return dict(zip(SESSIONS, pool.map(play, SESSIONS)))


def kept_of(name, lines):
    """The lines of a session that its file has."""
    first = SKIPPED.get(name)
    return lines[next(i for i, line in enumerate(lines) if line[1:] == first) if first else 0:]


def load(name, folder=FOLDER):
    return [tuple(line.split()) for line in (folder / f"{name}.txt").read_text().splitlines()]


def differences(kept, lines):
    """Where a session goes another way than its file. The times don't count:
    they change with what else the phone does."""
    ours, theirs = [line[1:] for line in kept], [line[1:] for line in lines]
    for i, (a, b) in enumerate(zip(ours, theirs)):
        if a != b:
            yield f"line {i + 1}: {' '.join(a)} became {' '.join(b)}"
            return
    if len(ours) != len(theirs):
        yield f"{len(theirs)} lines instead of {len(ours)}"


def unknown_places(touched, accesses):
    """The places that a session touched and tools/dspaccess.py doesn't know:
    a block's instructions show with the address of its first."""
    known = {}
    for a in accesses:
        if a.how != "call":
            known.setdefault((a.at, a.how), []).append((a.place, a.loose))
    for at, how, place in sorted(touched):
        if not any(place == p or loose and place >= p for n in range(0, 0x80, 2) for p, loose in known.get((at + n, how), ())):
            yield f"0x{at:08x} {'writes' if how == 'W' else 'reads'} 0x{place:08x}, which the code doesn't show"


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    run.add_argument("session", choices=SESSIONS)
    run.add_argument("--without", action="append", choices=WITHOUT, default=[])
    run.add_argument("--ms", type=int, help="run so long, past the session's end")
    sub.add_parser("capture")
    sub.add_parser("check")
    args = p.parse_args()
    if args.command == "run":
        lines, _, why = play(args.session, args.without, args.ms)
        print(*(" ".join(line) for line in lines), f"stopped: {why}", sep="\n")
        return
    runs = every()
    if args.command == "capture":
        FOLDER.mkdir(exist_ok=True)
        for name, (lines, _, _) in runs.items():
            lines = kept_of(name, lines)
            (FOLDER / f"{name}.txt").write_text("".join(" ".join(line) + "\n" for line in lines))
            print(f"{name}: {len(lines)} lines")
        return
    import mailbox
    import segments
    firmware = mailbox.Firmware(segments.load(options.default_dump()), ledger.load())
    accesses = [a for run in firmware.finder.runs.values() for a in run.found.values()]
    places = set().union(*(touched for _, touched, _ in runs.values()))
    problems = [f"{name}: {text}" for name, (lines, _, _) in runs.items() for text in differences(load(name), kept_of(name, lines))]
    ledger.stop_on([*problems, *unknown_places(places, accesses)])
    print(f"{len(runs)} sessions go as their files say, and the code shows the {len({at for at, _, _ in places})} blocks that"
          " touch the memory of the DSP in them")


if __name__ == "__main__":
    main()
