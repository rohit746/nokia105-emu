#!/usr/bin/env python3
"""The firmware that runs: every block the scenarios of tests/regress.py
execute, as seeds for the analysis and to count the functions that ran.

usage: .venv/bin/python -I tools/coverage.py OUT.txt

One line per block: address, 1 for Thumb, size in bytes. A block of another
program than the main one (tools/segments.py) has its name and a colon in
front. What the first boot stage runs of the flash is the main program's.
"""
import argparse
import collections
import concurrent.futures
import contextlib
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
from unicorn.arm_const import UC_ARM_REG_CPSR  # noqa: E402

THUMB = 1 << 5              # in the CPSR
FIRST_STAGE_END = 0x00010400    # flash the first boot stage ends by jumping to (observed)


class Recorder(emu.Machine):
    def __init__(self, args):
        self.executed = set()
        self.first_stage = True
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

    def _on_block(self, uc, addr, size, _):
        thumb = int(bool(uc.reg_read(UC_ARM_REG_CPSR) & THUMB))
        self.executed.add((self.running(addr), addr, thumb, size))
        super()._on_block(uc, addr, size, _)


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
    sizes = {}
    for program, address, thumb, size in blocks:
        sizes[program, address, thumb] = max(size, sizes.get((program, address, thumb), 0))
    found = collections.defaultdict(list)
    for (program, address, thumb), size in sorted(sizes.items()):
        found[program].append((address, thumb, size))
    return found


def main():
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0])
    p.add_argument("out", type=Path)
    args = p.parse_args()
    blocks = scenarios()
    args.out.write_text("".join(f"{ledger.prefix(program)}{address:x} {thumb} {size}\n"
                                for program, found in blocks.items() for address, thumb, size in found))
    print(f"{args.out}: " + ", ".join(f"{len(found)} blocks in {program}" for program, found in blocks.items()))


if __name__ == "__main__":
    main()
