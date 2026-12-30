#!/usr/bin/env python3
"""The jump stubs (veneers) of ps, kern and user: a row of the ledger for each, in
symbols/veneer.csv, made from the firmware alone.

usage: .venv/bin/python -I tools/veneers.py write    write the rows
       .venv/bin/python -I tools/veneers.py check    compare them with the firmware

Needs the dump (docs/DUMPING.md), not Ghidra. A veneer is the ARM word
0xe51ff004, ldr pc, [pc, #-4], and behind it the address it jumps to. What the
first boot stage copies or decodes to run elsewhere holds some too: those are no
code of the main program, and have no row here. Neither have those that jump into
the flash at its second address (AGAIN): no function starts where they go, so what
is to be said of them is in the rows of the module that calls them.

A row's name has the veneer's address and that of its target, never the
target's name, so naming a function leaves this file as it is. All are L2, also
those that a run executes: what the rows say follows from the two words, and no
run is needed to check it. A veneer that has a row at L2 or better in another
module keeps that one; a row below L2 is replaced.
"""
import argparse
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import ledger  # noqa: E402
import options  # noqa: E402
import segments  # noqa: E402
import tracks  # noqa: E402

SEGMENTS = "ps", "kern", "user"
AGAIN = segments.Segment("flash again", 0x10000000, 0, bytes(0x400000))


def find(parts):
    """veneer -> the word behind it, of those in SEGMENTS."""
    images, found = tracks.boot_images(parts), {}
    for s in parts:
        if s.name not in SEGMENTS:
            continue
        for at in tracks.veneers([s]):
            word = s.data[at + 4 - s.address:][:4]
            if len(word) < 4 or any(start <= at < end for start, end in images):
                continue
            target, = struct.unpack("<I", word)
            if not tracks.inside([AGAIN], target):
                found[at] = target
    return found


def goes_to(at, word, parts, programs):
    """Where a veneer jumps, as the ledger writes it. The flash of the first
    boot stage jumps into that stage's memory, and ps into the internal SRAM as
    the firmware fills it (docs/HARDWARE.md, "Boot stages"): the programs at
    those addresses."""
    address = word & ~1
    for program in programs:
        own = [s for s in program.parts if s.name not in program.shared]
        if tracks.inside(tracks.of_main(program), at) and tracks.inside(own, address):
            return f"{program.name}:0x{address:08x}"
    if not tracks.inside(parts, address) or (address & 3 and not word & 1):
        raise SystemExit(f"0x{at:08x} goes to {word:#010x}, where no code is")
    return f"0x{address:08x}"


def row(at, target, thumb):
    """The row of the veneer at an address."""
    return ledger.Row(f"0x{at:08x}", "arm", f"veneer_{at:08x}_to_{segments.split(target)[1]:08x}", ledger.VENEER, "L2",
                      f"jumps to {target} ({'Thumb' if thumb else 'ARM'}) and has its signature; inferred: from its code")


def plan(rows, made):
    """The ledger's rows as they should be, sorted; made: the rows of the veneers."""
    at = {r.address for r in made}
    kept = [r for r in rows if r.module != ledger.VENEER
            and (r.address not in at or (r.kind == "arm" and r.level in ("L2", "L3")))]
    there = {r.address for r in kept}
    return sorted([*kept, *(r for r in made if r.address not in there)], key=lambda r: r.key)


def differences(rows, wanted):
    """What is wrong with the ledger's rows, a line for each address."""
    have, want = {r.address: r for r in rows}, {r.address: r for r in wanted}
    found = []
    for r in sorted({*rows} ^ {*wanted}, key=lambda r: r.key):
        if r.address not in want:
            found.append(f"{r.address}: {r.name} is no veneer")
        elif r == want[r.address]:
            old = have.get(r.address)
            found.append(f"{r.address}: a veneer without a row at L2" if old is None or old.module != ledger.VENEER else
                         f"{r.address}: the row doesn't say what the firmware has: {r.name}, {r.evidence}")
    return found


def main():
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0])
    p.add_argument("command", choices=("write", "check"))
    args = p.parse_args()
    dump = options.default_dump()
    parts, programs = segments.load(dump), segments.programs(dump)
    made = [row(at, goes_to(at, word, parts, programs), word & 1) for at, word in find(parts).items()]
    rows = ledger.load()
    wanted = plan(rows, made)
    found = differences(rows, wanted)
    if args.command == "check":
        ledger.stop_on(found and [*found, "tools/veneers.py write makes the rows"])
        print(f"{len(made)} veneers in {', '.join(SEGMENTS)} are in the ledger as the firmware has them")
    else:
        ledger.save(wanted)
        print(f"{len(made)} veneers in {', '.join(SEGMENTS)}, {len(found)} rows changed")


if __name__ == "__main__":
    main()
