#!/usr/bin/env python3
"""Sessions between the firmware and the DSP (dsp.py): what goes by in the
memory they share, and what layer 1 does without one answer or another
(docs/DSP.md).

usage: .venv/bin/python -I tools/dspplay.py run SESSION [--without ANSWER] [--ms N]
       .venv/bin/python -I tools/dspplay.py capture      write tests/sessions/
       .venv/bin/python -I tools/dspplay.py check        compare those files, the program that the DSP got, and
                                                         the places that the sessions touch, with the runs and the code

  silent    the DSP answers no table: layer 1 waits for the first answer
  search    the phone as it is, with no cell anywhere: both power sweeps, and the search for a cell on the first channel
  cell      the network of cell.py, with a card that asks for no PIN: the phone finds its cells, reads them,
            registers and rests again; its file begins when the second sweep is reported, as all before
            goes as in "search". It is a phone with nothing of its owner (nv_items.home)
  call      the same phone calls a made-up number, a key is pressed, another cell gets loud enough to be
            heard, and the phone ends the call; its file begins when layer 1 is sent to the traffic channel, and
            ends when it goes back to its cell
  late      the same phone on its cell, whose request for more frames comes too late once: its file begins
            when the DSP says that it slept for want of them, and ends with the next paging block, which is whole

--without leaves one kind of answer out: tables, slept, stopped, frames, wanted,
levels, measured or search.

A line of a session's file is the time in ms, what it is, and numbers in hexadecimal:

  command   the number and the four halfwords behind it, from the ring at +0x33c
  message   the same, from the ring at +0x390
  frame     the place in the ring at +0x000, the frame's first six halfwords, and the
            channels in it without their gains, "-" where there is none
  level     channel, level, and how the measurement went, from the ring at +0x5c0
  block     the type, whether it is broken, the frame, and the cell, from the ring at +0x40c
  sent      the kind of a block that the phone sent, and how many bytes it has, from the ring at +0x240
  access    the byte of an access burst, and its frame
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
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import cell  # noqa: E402
import dsp  # noqa: E402
import dsp_extract  # noqa: E402
import emu  # noqa: E402
import ledger  # noqa: E402
import nv_items  # noqa: E402
import options  # noqa: E402
import savedphone  # noqa: E402
import simcard  # noqa: E402
from unicorn import UC_HOOK_CODE  # noqa: E402
from unicorn import arm_const as arm  # noqa: E402

FOLDER = ROOT / "tests" / "sessions"
SIGNAL_SEND, STATE_SET = 0x00019340, 0x0402d36a
RTC = "2026-10-29T09:00:05"
MS = options.BLOCKS_PER_MS
WITHOUT = "tables", "slept", "stopped", "frames", "wanted", "levels", "measured", "search"
# the messages among those; the marks 04 keep coming but for the lowest, which wants more frames
MESSAGES_LEFT_OUT = {"tables": 0x0f, "slept": 0x0a, "stopped": 0x00, "measured": 0x05, "search": 0x08, "wanted": 0x04}


class Forgetful(dsp.Dsp):
    """The DSP without some of its answers. late: from when on one message 04 that
    wants frames comes late, and by how much, in ms."""

    def __init__(self, machine, cells=None, without=(), late=None):
        self.without, self.late = set(without), late
        super().__init__(machine, cells)

    def message(self, number, *values):
        if self.late and number == 0x04 and values[0] & 1 and self.m.nblocks >= self.late[0] * MS:
            (_, ms), self.late = self.late, None
            self.later(ms, lambda: self.message(number, *values))
            return
        if not any(MESSAGES_LEFT_OUT.get(what) == number for what in self.without):
            super().message(number, *values)

    def add(self, ring, values):
        return not (ring == dsp.LEVELS and "levels" in self.without) and super().add(ring, values)

    def _start_frames(self):
        if "frames" not in self.without:
            super()._start_frames()


class Session(emu.Machine):
    """The phone, and what goes by between it and its DSP."""

    def __init__(self, args, without=(), until=None, late=None, **given):
        args.trace_limit, args.trace_after = 1, 1 << 62     # so that every access comes through Python
        self.lines, self.touched, self.until = [], set(), until
        self.make_dsp = lambda: Forgetful(self, without=without, late=late)
        super().__init__(args, **given)
        self.dsp.note = self.note
        for address, function in ((SIGNAL_SEND, self.signal), (STATE_SET, self.state)):
            self.uc.hook_add(UC_HOOK_CODE, self._guard(function), begin=address, end=address)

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
        if base == dsp.SHARED and offset < 0x2000:
            self.touched.add((self._pc(), "R", base + offset))
        return super()._mmio_read(uc, offset, size, base)

    def _mmio_write(self, uc, offset, size, value, base):
        if base == dsp.SHARED and offset < 0x2000:
            self.touched.add((self._pc(), "W", base + offset))
        super()._mmio_write(uc, offset, size, value, base)


def found(signal, times=1):
    """Whether a session has had a signal so often: its end. One that T_P_RRA hands on counts twice."""
    return lambda lines: lines[-1][1:3] == ("signal", signal) and sum(x[1:3] == ("signal", signal) for x in lines) == times


class Plan(NamedTuple):
    """What a session is: whether there is a network, and a card in the phone, the
    answers left out, when it ends, and after how many ms at the latest."""
    network: bool
    without: tuple
    until: object
    ms: int
    late: tuple = None  # of Forgetful
    keys: str = ""      # what is pressed: --keys
    before: object = lambda phone: None     # what is done to the phone and its network first


def another_cell_later(phone):
    """The second cell is heard from the first second of the call on."""
    phone.network.calls.picks_up = 1
    other, level = phone.network.cells[1], phone.network.cells[1].level
    other.level = 0
    phone.schedule(17_700 * MS, lambda: setattr(other, "level", level))


SLEPT = "message", "1a", "0", "0", "0", "0"
SESSIONS = {"silent": Plan(False, ("tables",), None, 12_000), "search": Plan(False, (), found("1e19"), 6_000),
            "cell": Plan(True, (), found("1e14", 4), 30_000),
            "call": Plan(True, (), found("121a", 3), 40_000,
                         keys="13000:5,13500:5,14000:5,14500:0,15000:1,15500:call,19300:7,19800:rsoft,20300:end",
                         before=another_cell_later),
            "late": Plan(True, (), lambda lines: lines[-1][1:3] == ("block", "9") and SLEPT in (line[1:] for line in lines),
                         30_000, late=(14_000, 28))}
SKIPPED = {"cell": ("signal", "1e13"), "call": ("signal", "120d"), "late": SLEPT}      # what a file begins with


def play(name, without=(), ms=None):
    """(the lines of a session, the places it touched, why it ended, the DSP's
    program)"""
    plan = SESSIONS[name]
    more, given = [], {}
    with tempfile.TemporaryDirectory() as out, contextlib.redirect_stdout(io.StringIO()):
        if plan.network:
            dump = options.default_dump() / "flash.bin"
            saved = savedphone.SavedPhone(Path(out) / "phone", dump, log=lambda _: None)
            saved.save(nv_items.home(dump.read_bytes()))
            card = simcard.Card()
            card.pins[simcard.PIN].on = False
            more, given = ["--state", str(saved.path), "--sim-card", "--keys", plan.keys], dict(sim_card=card, network=cell.made_up())
        machine = Session(options.parse_args(["--rtc-time", RTC, "--out", out, "--max-blocks", str((ms or plan.ms) * MS), *more]),
                          (*plan.without, *without), None if ms else plan.until, plan.late, **given)
        plan.before(machine)
        machine.run()
    if machine.failed:
        raise SystemExit(f"{name}: the emulator failed: {machine.stop_reason}")
    if machine.dsp.reported and not without:
        raise SystemExit(f"{name}: the DSP says: {'; '.join(machine.dsp.reported)}")
    return machine.lines, machine.touched, machine.stop_reason, bytes(machine.dsp.program)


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
        lines, _, why, _ = play(args.session, args.without, args.ms)
        print(*(" ".join(line) for line in lines), f"stopped: {why}", sep="\n")
        return
    runs = every()
    if args.command == "capture":
        FOLDER.mkdir(exist_ok=True)
        for name, (lines, *_) in runs.items():
            lines = kept_of(name, lines)
            (FOLDER / f"{name}.txt").write_text("".join(" ".join(line) + "\n" for line in lines))
            print(f"{name}: {len(lines)} lines")
        return
    import mailbox
    import segments
    firmware = mailbox.Firmware(segments.load(options.default_dump()), ledger.load())
    accesses = [a for run in firmware.finder.runs.values() for a in run.found.values()]
    places = set().union(*(touched for _, touched, *_ in runs.values()))
    problems = [f"{name}: {text}" for name, (lines, *_) in runs.items() for text in differences(load(name), kept_of(name, lines))]
    program = dsp_extract.extract()
    problems += [f"{name}: the DSP got another program than the firmware sends" for name, (*_, got) in runs.items() if got != program]
    ledger.stop_on([*problems, *unknown_places(places, accesses)])
    print(f"{len(runs)} sessions go as their files say, and the code shows the {len({at for at, _, _ in places})} blocks that"
          " touch the memory of the DSP in them")


if __name__ == "__main__":
    main()
