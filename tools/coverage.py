#!/usr/bin/env python3
"""The firmware that runs: every block the scenarios of tests/regress.py
execute, as seeds for the analysis and to count the functions that ran.

usage: .venv/bin/python -I tools/coverage.py OUT.txt
       .venv/bin/python -I tools/coverage.py --reads OUT.txt
       .venv/bin/python -I tools/coverage.py --calls OUT.txt

One line per block: address, 1 for Thumb, size in bytes, 1 if it was called: a
function starts there. A block of another program than the main one
(tools/segments.py) has its name and a colon in front. What the first boot stage
runs of the flash is the main program's.

--calls lists where the computed calls went instead (calls.py), one line for
each site and target: the site (with its program in front), 1 for Thumb, the
target, 1 for Thumb, and how many times, in all scenarios and the extra runs
(EXTRA).

--reads lists what the firmware reads of the main program's segments instead,
in the scenarios and the extra runs, one line per instruction, address read
and size: the instruction's address (with its program in front, as above), the
address and the size in bytes. What the LZMA engine decodes from them is read
by `lzma:20e00000`, the engine (ENGINE).
Addresses only, nothing that was read. Reading is watched only here: a run of
the emulator doesn't.
"""
import argparse
import collections
import concurrent.futures
import contextlib
import ctypes
import dataclasses
import io
import random
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import arm_exc  # noqa: E402
import calls  # noqa: E402
import emu  # noqa: E402
import ledger  # noqa: E402
import lzma_engine  # noqa: E402
import options  # noqa: E402
import regress  # noqa: E402
import segments  # noqa: E402
from unicorn import UC_HOOK_MEM_READ, arm_const  # noqa: E402
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC  # noqa: E402
from unicorn.unicorn_py3.unicorn import uc_hook_h, uclib  # noqa: E402

THUMB, MODE = 1 << 5, 0x1f  # in the CPSR
BRANCH = 0x800              # how far a Thumb branch goes
REGISTERS = [getattr(arm_const, f"UC_ARM_REG_R{n}") for n in range(13)]
SMALL_PAGE, LARGE_PAGE, TINY_PAGE = 2, 1, 3     # the kinds of an ARMv5 second level descriptor


@dataclasses.dataclass
class Block:
    addr: int
    end: int
    thumb: int
    lone: bool          # one instruction
    lr: int
    called: bool = False


class Recorder(emu.Machine):
    def __init__(self, args, parts=None):
        """parts: the main program's segments, to note what is read of them."""
        self.executed = set()
        self.last = {}          # CPU mode -> the Block before
        self._record_blocks = True
        super().__init__(args)
        self.reads = None
        if parts:
            self.watch_reads(parts)

    def watch_reads(self, parts):
        """Note what is read of the main program's segments: in the flash, in
        PSRAM, and in the pages of user and rsrc, which the abort handler has
        the LZMA engine decode into frames of PSRAM (docs/HARDWARE.md)."""
        self.reads = set()
        self.direct = [(s.address, s.address + len(s.data)) for s in parts if s.address < emu.IRAM_BASE
                       and not s.address >> 27]
        paged = [(s.address, s.address + len(s.data)) for s in parts if s.address >> 27]
        self.paged = (min(a for a, _ in paged), max(b for _, b in paged)) if paged else (0, 0)
        self.frames = {}        # 1 KB frame -> the virtual address it holds, or None
        ranges = ((0, self.flash_size), (emu.FLASH_BASE, self.flash_size), (emu.PSRAM_BASE, emu.PSRAM_SIZE))
        if self._trace is not None:
            t = self._trace
            assert len(self.direct) <= len(t.direct_start), f"too many direct segments: {len(self.direct)}"
            t.n_direct = len(self.direct)
            for i, (a, b) in enumerate(self.direct):
                t.direct_start[i], t.direct_end[i] = a, b
            t.record_reads = 1
            self._map_frames_cb = ctypes.CFUNCTYPE(None)(self._guard(self.map_frames))
            t.map_frames = ctypes.cast(self._map_frames_cb, ctypes.c_void_p).value
            self._read_hooks = []
            for base, size in ranges:
                hh = uc_hook_h()
                err = uclib.uc_hook_add(self.uc._uch, ctypes.byref(hh), UC_HOOK_MEM_READ,
                                        ctypes.cast(self._trace_lib.trace_read_hook, ctypes.c_void_p),
                                        ctypes.c_void_p(ctypes.addressof(t)), base, base + size - 1)
                if err:
                    raise SystemExit(f"uc_hook_add failed: error {err}")
                self._read_hooks.append(hh)
        else:
            for base, size in ranges:
                self.uc.hook_add(UC_HOOK_MEM_READ, self._guard(self._on_read), begin=base, end=base + size - 1)
        start = self.write_handlers[lzma_engine.LZMA_BASE + lzma_engine.START]
        self.sources = {}       # where the LZMA engine decoded from -> that place as _on_read() has it, or None

        def decode(value):
            if value & lzma_engine.CTRL_START:
                source = self.lzma.reg(lzma_engine.SRC)
                self.sources[source] = engine_source(source, self.rom_at_zero, self.flash_size)
            if value & lzma_engine.CTRL_START and value & lzma_engine.CTRL_WINDOWED:
                lz = self.lzma
                first = lz.reg(lzma_engine.DST)
                for frame in range(first & ~0x3ff, first + lz.reg(lzma_engine.DST_LEN), 0x400):
                    self.frames[frame] = None
                    if self._trace is not None and emu.PSRAM_BASE <= frame < emu.PSRAM_BASE + emu.PSRAM_SIZE:
                        self._trace.frames[(frame - emu.PSRAM_BASE) >> 10] = 1
            start(value)
        self.write_handlers[lzma_engine.LZMA_BASE + lzma_engine.START] = decode

    def _on_read(self, uc, access, address, size, value, _):
        if address >= emu.FLASH_BASE:
            address -= emu.FLASH_BASE
        elif address < emu.PSRAM_BASE and self.rom_at_zero:
            return
        if not any(a <= address < b for a, b in self.direct):
            frame = address & ~0x3ff
            if frame not in self.frames:
                return
            if self.frames[frame] is None:
                self.map_frames()
            if self.frames[frame] is None:
                return
            address = self.frames[frame] | address & 0x3ff
        pc = self.reg(UC_ARM_REG_PC)
        self.reads.add((self.program_of(pc), pc, address, size))

    def map_frames(self):
        """Which pages of user and rsrc the frames hold, from the page tables."""
        trace = getattr(self, "_trace", None)
        for frame in self.frames:
            self.frames[frame] = None
            if trace is not None and emu.PSRAM_BASE <= frame < emu.PSRAM_BASE + emu.PSRAM_SIZE:
                trace.frames[(frame - emu.PSRAM_BASE) >> 10] = 1
        table = arm_exc.cp15(self.uc, 2) & 0xffffc000
        first, end = self.paged
        for mb in range(first >> 20, end + 0xfffff >> 20):
            entry = struct.unpack("<I", self.uc.mem_read(table + 4 * mb, 4))[0]
            if entry & 3 == 1:              # a coarse table of 256 entries
                pages = struct.unpack("<256I", self.uc.mem_read(entry & 0xfffffc00, 0x400))
                for i, page in enumerate(pages):
                    for k in range(4):
                        if page & 3 == SMALL_PAGE:
                            self.map_frame((page & 0xfffff000) + 0x400 * k, mb << 20 | i << 12 | k << 10)
                        elif page & 3 == LARGE_PAGE:
                            self.map_frame((page & 0xffff0000) + (i << 12 & 0xffff) + 0x400 * k, mb << 20 | i << 12 | k << 10)
            elif entry & 3 == 3:            # a fine table of 1024
                pages = struct.unpack("<1024I", self.uc.mem_read(entry & 0xfffff000, 0x1000))
                for i, page in enumerate(pages):
                    if page & 3 == TINY_PAGE:
                        self.map_frame(page & 0xfffffc00, mb << 20 | i << 10)
                    elif page & 3 == SMALL_PAGE:
                        self.map_frame((page & 0xfffff000) + (i & 3) * 0x400, mb << 20 | i << 10)

    def map_frame(self, frame, virtual):
        if frame in self.frames:
            self.frames[frame] = virtual
            trace = getattr(self, "_trace", None)
            if trace is not None and emu.PSRAM_BASE <= frame < emu.PSRAM_BASE + emu.PSRAM_SIZE:
                trace.frames[(frame - emu.PSRAM_BASE) >> 10] = virtual

    def called(self, mode, addr, thumb, size, lr, registers=list):
        """A call sets lr to the end of its block. A lone jump where it arrives,
        a veneer, passes it on when it goes where a register says or where a
        plain branch can't: else it is a function that starts with one, to its
        loop's condition. By mode, since an exception can come in between: a
        page that isn't there yet, for one. After a data abort a block goes on
        in the middle, which is no call."""
        last = self.last.get(mode)
        self.last[mode] = now = Block(addr, addr + size, thumb, size == (2 if thumb else 4), lr)
        if not last or last.addr <= addr <= last.end or addr == lr & ~1:
            return False
        now.called = lr == last.end | last.thumb or (last.called and last.lone and lr == last.lr and (
            thumb != last.thumb or abs(addr - last.addr) > BRANCH or addr | thumb in registers()))
        return now.called

    def _on_block(self, uc, addr, size, _):
        cpsr = self.reg(UC_ARM_REG_CPSR)
        mode, thumb = cpsr & MODE, int(bool(cpsr & THUMB))
        called = self.called(mode, addr, thumb, size, self.reg(UC_ARM_REG_LR),
                             lambda: map(self.reg, REGISTERS))
        self.executed.add((self.running(addr), addr, thumb, size, int(called)))
        super()._on_block(uc, addr, size, _)
        if self.reg(UC_ARM_REG_CPSR) & MODE != mode:     # an interrupt came first
            del self.last[mode]


def engine_source(source, rom_at_zero, flash_size):
    """Where the LZMA engine decodes from, as a read of the CPU has it: the
    flash through its window at its own address, and None for the boot ROM
    while it is at 0."""
    if emu.FLASH_BASE <= source < emu.FLASH_BASE + flash_size:
        return source - emu.FLASH_BASE
    return None if source < emu.PSRAM_BASE and rom_at_zero else source


# the reader of what the LZMA engine decodes (docs/HARDWARE.md, "Data in the gaps")
ENGINE = "lzma", lzma_engine.LZMA_BASE


def record(args, parts=None):
    """The blocks a run of the machine executes, what it read of the main
    program's segments if given them (else None), how it ended, and with
    args.calls where its computed branches went (calls.CallLog.found, else
    None). What the LZMA engine decodes from those segments it reads too, as
    ENGINE: the bytes it took, from where the stream starts, through the
    flash's window as well, and not from the boot ROM at 0."""
    with contextlib.redirect_stdout(io.StringIO()):
        machine = Recorder(args, parts)
        machine.run()
    if machine.failed:
        raise SystemExit(f"the emulator failed: {machine.stop_reason}")
    if machine.reads is not None:
        machine.reads.update((*ENGINE, at, size) for source, size in machine.lzma.inputs
                             if (at := machine.sources.get(source)) is not None and size
                             and any(a <= at and at + size <= b for a, b in machine.direct))
    return machine.executed, machine.reads, machine.stop_reason, machine.calls and machine.calls.found


def run_scenario(name, reads=False, calls=False):
    """The blocks a scenario executes, what it reads if asked, and if asked
    where its computed calls went (calls.CallLog.found, else None)."""
    sc = regress.SCENARIOS[name]
    with tempfile.TemporaryDirectory() as out:
        args = options.parse_args(["--rtc-time", sc["rtc"], "--keys", sc["keys"], "--out", out,
                                   "--max-blocks", str(sc["ms"] * options.BLOCKS_PER_MS), *sc.get("args", []),
                                   *(["--calls", str(Path(out) / "calls.txt")] if calls else [])])
        blocks, found, stop, branches = record(args, segments.load(args.dump) if reads else None)
    if not stop.startswith(sc.get("stop", "block budget")):
        raise SystemExit(f"{name}: the emulator stopped early: {stop}")
    return blocks, found or set(), branches


def scenarios():
    """program -> the blocks all scenarios execute in it, sorted. A block seen
    in two sizes is listed once, at its longest."""
    with concurrent.futures.ProcessPoolExecutor() as pool:
        return longest(set().union(*(blocks for blocks, *_ in pool.map(run_scenario, regress.SCENARIOS))))


def runs(extra=True):
    """The blocks, as scenarios() has them, (program, instruction, address,
    size) of every read of the main program's segments in all runs, sorted,
    and where the computed calls of those and of the extra runs went
    (calls.CallLog.found, added up): all from the same runs. The blocks of the
    main program that the extra runs execute are under RAN_EXTRA: not counted
    as executed, but code that ran. Without extra, no calls and no extra runs."""
    n = len(regress.SCENARIOS)
    with concurrent.futures.ProcessPoolExecutor() as pool:
        found = pool.map(run_scenario, regress.SCENARIOS, [True] * n, [extra] * n)
        more = pool.map(run_extra, EXTRA if extra else ())      # both run at once
        found, more = list(found), list(more)
    blocks = longest(set().union(*(b for b, _, _ in found)))
    if more:
        blocks[RAN_EXTRA] = longest(set().union(*(b for b, _, _ in more))).get(ledger.MAIN, [])
    return (blocks, sorted(set().union(*(r for _, r, _ in found + more))),
            sum((c for *_, c in found if c), sum((c for *_, c in more), collections.Counter())))


# Runs beside the scenarios, only to see where computed calls go: each opens an
# app of the main menu from the home screen (the menu opens on Messages, in a
# grid of three columns) and presses keys in it at random, from a fixed seed.
# They have no reference, and what they run is not counted as executed.
APPS = {"calls": "up,left", "contacts": "up", "clock": "up,right", "radio": "left", "messages": "", "torch": "right",
        "calculator": "down,left", "calendar": "down", "snake": "down,right", "settings": "down,down,left",
        "pay": "down,down", "tetris": "down,down,right", "racing": "down,down,down,left", "doodle": "down,down,down",
        "crossy": "down,down,down,right"}
RANDOM_KEYS = ["up", "down", "left", "right", "select", "select", "select", "lsoft", "lsoft", "rsoft",
               *"0123456789", "*", "#"]
EXTRA_MS, EXTRA_RTC = 90000, "2026-10-29T09:00:05"


def app_keys(app, seed=1, ms=EXTRA_MS):
    """--keys of an extra run."""
    rnd = random.Random(f"{app} {seed}")
    keys, t = ["10000:select"], 11000
    for key in filter(None, APPS[app].split(",")):
        keys.append(f"{t}:{key}")
        t += 500
    keys.append(f"{t}:select")
    t += 2000
    while t < ms - 1000:
        keys.append(f"{t}:{rnd.choice(RANDOM_KEYS)}")
        t += rnd.choice((400, 700, 1000, 1500))
    return ",".join(keys)


EXTRA = {f"app {app}": app_keys(app) for app in APPS}
RAN_EXTRA = "extra"         # the key of the blocks the extra runs execute of the main program, in runs()


def run_extra(name):
    """The blocks an extra run executes, what it reads of the main program's
    segments and where its computed calls went, as run_scenario() has them.
    It may end as it ends."""
    with tempfile.TemporaryDirectory() as out:
        args = options.parse_args(["--rtc-time", EXTRA_RTC, "--keys", EXTRA[name], "--out", out,
                                   "--max-blocks", str(EXTRA_MS * options.BLOCKS_PER_MS), "--calls", str(Path(out) / "calls")])
        blocks, found, _, branches = record(args, segments.load(args.dump))
    return blocks, found, branches


def calls_of_extra(name):
    """Where the computed calls of an extra run went."""
    with tempfile.TemporaryDirectory() as out:
        args = options.parse_args(["--rtc-time", EXTRA_RTC, "--keys", EXTRA[name], "--out", out,
                                   "--max-blocks", str(EXTRA_MS * options.BLOCKS_PER_MS), "--calls", str(Path(out) / "calls")])
        return calls_of(args)


def calls_of(args):
    """Where the computed calls of a run with args.calls went
    (calls.CallLog.found), the run of a plain machine: what it executes is
    not counted, so no Recorder notes it, which would take twice as long."""
    with contextlib.redirect_stdout(io.StringIO()):
        machine = emu.Machine(args)
        machine.run()
    if machine.failed:
        raise SystemExit(f"the emulator failed: {machine.stop_reason}")
    return machine.calls.found


def computed_branches():
    """Where the computed calls of all scenarios and extra runs went:
    calls.CallLog.found, added up."""
    with concurrent.futures.ProcessPoolExecutor() as pool:
        found = pool.map(run_scenario, regress.SCENARIOS, [False] * len(regress.SCENARIOS), [True] * len(regress.SCENARIOS))
        more = pool.map(calls_of_extra, EXTRA)
        found, more = list(found), list(more)
    return sum((counted for *_, counted in found), sum(more, collections.Counter()))


def longest(blocks):
    seen = {}
    for program, address, thumb, size, called in blocks:
        size_before, called_before = seen.get((program, address, thumb), (0, 0))
        seen[program, address, thumb] = max(size, size_before), max(called, called_before)
    found = collections.defaultdict(list)
    for (program, address, thumb), (size, called) in sorted(seen.items()):
        found[program].append((address, thumb, size, called))
    return found


def main():
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0])
    p.add_argument("out", type=Path)
    what = p.add_mutually_exclusive_group()
    what.add_argument("--reads", action="store_true", help="list what is read instead")
    what.add_argument("--calls", action="store_true", help="list where computed calls went instead")
    args = p.parse_args()
    if args.calls:
        log = calls.CallLog(None)
        log.found = computed_branches()
        args.out.write_text("".join(log.lines(ledger.prefix)))
        print(f"{args.out}: {len(log.found)} sites and targets, {len({k[:3] for k in log.found})} sites")
        return
    if args.reads:
        _, found, _ = runs()
        args.out.write_text("".join(f"{ledger.prefix(program)}{pc:x} {address:x} {size}\n"
                                    for program, pc, address, size in found))
        print(f"{args.out}: {len(found)} reads")
        return
    blocks = scenarios()
    args.out.write_text("".join(f"{ledger.prefix(program)}{address:x} {thumb} {size} {called}\n"
                                for program, found in blocks.items() for address, thumb, size, called in found))
    print(f"{args.out}: " + ", ".join(f"{len(found)} blocks in {program}" for program, found in blocks.items()))


if __name__ == "__main__":
    main()
