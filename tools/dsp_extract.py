#!/usr/bin/env python3
"""Extract the program the firmware uploads to the DSP, from a boot in the
emulator. It is firmware: keep it out of git.

usage: .venv/bin/python -I tools/dsp_extract.py OUT.bin
"""
import argparse
import contextlib
import io
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import emu  # noqa: E402
import options  # noqa: E402
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1  # noqa: E402

# kern code that sends r1 16-bit words from r0 through 0x30000000 (observed)
UPLOAD = 0x0400975e
BOOT_MS = 12000
RTC = "2026-10-27T10:09:00"


def extract(*more):
    """The program as uploaded."""
    with tempfile.TemporaryDirectory() as out, contextlib.redirect_stdout(io.StringIO()):
        machine = emu.Machine(options.parse_args(["--rtc-time", RTC, "--out", out, "--break", hex(UPLOAD),
                                                  "--max-blocks", str(BOOT_MS * options.BLOCKS_PER_MS), *more]))
        machine.run()
    if not (machine.stop_reason or "").startswith("breakpoint"):
        raise SystemExit(f"{UPLOAD:#010x} was not reached: not the firmware this is for?")
    read = machine.uc.reg_read
    return bytes(machine.uc.mem_read(read(UC_ARM_REG_R0), 2 * read(UC_ARM_REG_R1)))


def main():
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0])
    p.add_argument("out", type=Path)
    args = p.parse_args()
    program = extract()
    args.out.write_bytes(program)
    print(f"{args.out}: {len(program) // 2} words")


if __name__ == "__main__":
    main()
