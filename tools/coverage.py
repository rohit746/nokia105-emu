#!/usr/bin/env python3
"""The firmware that runs: every block the scenarios of tests/regress.py
execute, as seeds for the analysis and to count the functions that ran.

usage: .venv/bin/python -I tools/coverage.py OUT.txt

One line per block: address, 1 for Thumb, size in bytes. Left out, because
two programs use the same addresses: the boot ROM, which is at 0 until the
remap, and the internal SRAM, where each boot stage loads its own code.
"""
import argparse
import concurrent.futures
import contextlib
import io
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import emu  # noqa: E402
import options  # noqa: E402
import regress  # noqa: E402
from unicorn.arm_const import UC_ARM_REG_CPSR  # noqa: E402

THUMB = 1 << 5              # in the CPSR


class Recorder(emu.Machine):
    def __init__(self, args):
        self.executed = set()
        args.slow = True        # a call for every block
        super().__init__(args)

    def _on_block(self, uc, addr, size, _):
        if addr < emu.IRAM_BASE and not (self.rom_at_zero and addr < emu.BOOTROM_SIZE):
            self.executed.add((addr, int(bool(uc.reg_read(UC_ARM_REG_CPSR) & THUMB)), size))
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
    """The blocks all scenarios execute, sorted. A block seen in two
    sizes is listed once, at its longest."""
    with concurrent.futures.ProcessPoolExecutor() as pool:
        return longest(set().union(*pool.map(run_scenario, regress.SCENARIOS)))


def longest(blocks):
    sizes = {}
    for address, thumb, size in blocks:
        sizes[address, thumb] = max(size, sizes.get((address, thumb), 0))
    return sorted((address, thumb, size) for (address, thumb), size in sizes.items())


def main():
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0])
    p.add_argument("out", type=Path)
    args = p.parse_args()
    blocks = scenarios()
    args.out.write_text("".join(f"{address:x} {thumb} {size}\n" for address, thumb, size in blocks))
    print(f"{args.out}: {len(blocks)} blocks")


if __name__ == "__main__":
    main()
