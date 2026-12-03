#!/usr/bin/env python3
"""The firmware that runs: every block the scenarios of tests/regress.py
execute, as seeds for the analysis and to count the functions that ran.

usage: .venv/bin/python -I tools/coverage.py OUT.txt

One line per block: address, 1 for Thumb, size in bytes, 1 if it was called: a
function starts there. A block of another program than the main one
(tools/segments.py) has its name and a colon in front. What the first boot stage
runs of the flash is the main program's.
"""
import argparse
import collections
import concurrent.futures
import contextlib
import dataclasses
import io
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import emu  # noqa: E402
import ledger  # noqa: E402
import options  # noqa: E402
import regress  # noqa: E402
from unicorn import arm_const  # noqa: E402
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_LR  # noqa: E402

THUMB, MODE = 1 << 5, 0x1f  # in the CPSR
BRANCH = 0x800              # how far a Thumb branch goes
REGISTERS = [getattr(arm_const, f"UC_ARM_REG_R{n}") for n in range(13)]
FIRST_STAGE_END = 0x00010400    # flash the first boot stage ends by jumping to (observed)


@dataclasses.dataclass
class Block:
    addr: int
    end: int
    thumb: int
    lone: bool          # one instruction
    lr: int
    called: bool = False


class Recorder(emu.Machine):
    def __init__(self, args):
        self.executed = set()
        self.first_stage = True
        self.last = {}          # CPU mode -> the Block before
        args.slow = True        # a call for every block
        super().__init__(args)

    def running(self, addr):
        """The program a block that starts now belongs to."""
        if self.rom_at_zero:
            return "bootrom"
        if addr == FIRST_STAGE_END:
            self.first_stage = False
        if self.first_stage:
            return ledger.MAIN if addr < self.flash_size else "boot1"
        return ledger.MAIN if addr < emu.IRAM_BASE else "iram"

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
        cpsr = uc.reg_read(UC_ARM_REG_CPSR)
        mode, thumb = cpsr & MODE, int(bool(cpsr & THUMB))
        called = self.called(mode, addr, thumb, size, uc.reg_read(UC_ARM_REG_LR),
                             lambda: map(uc.reg_read, REGISTERS))
        self.executed.add((self.running(addr), addr, thumb, size, int(called)))
        super()._on_block(uc, addr, size, _)
        if uc.reg_read(UC_ARM_REG_CPSR) & MODE != mode:     # an interrupt came first
            del self.last[mode]


def record(args):
    """The blocks a run of the machine executes, and how it ended."""
    with contextlib.redirect_stdout(io.StringIO()):
        machine = Recorder(args)
        machine.run()
    if machine.failed:
        raise SystemExit(f"the emulator failed: {machine.stop_reason}")
    return machine.executed, machine.stop_reason


def run_scenario(name):
    sc = regress.SCENARIOS[name]
    with tempfile.TemporaryDirectory() as out:
        blocks, stop = record(options.parse_args(["--rtc-time", sc["rtc"], "--keys", sc["keys"], "--out", out,
                                                  "--max-blocks", str(sc["ms"] * options.BLOCKS_PER_MS),
                                                  *sc.get("args", [])]))
    if not stop.startswith(sc.get("stop", "block budget")):
        raise SystemExit(f"{name}: the emulator stopped early: {stop}")
    return blocks


def scenarios():
    """program -> the blocks all scenarios execute in it, sorted. A block seen
    in two sizes is listed once, at its longest."""
    with concurrent.futures.ProcessPoolExecutor() as pool:
        return longest(set().union(*pool.map(run_scenario, regress.SCENARIOS)))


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
    args = p.parse_args()
    blocks = scenarios()
    args.out.write_text("".join(f"{ledger.prefix(program)}{address:x} {thumb} {size} {called}\n"
                                for program, found in blocks.items() for address, thumb, size, called in found))
    print(f"{args.out}: " + ", ".join(f"{len(found)} blocks in {program}" for program, found in blocks.items()))


if __name__ == "__main__":
    main()
