#!/usr/bin/env python3
"""Which driver writes which ID into the firmware's log, and where the drivers
raise assertions: docs/driver-ids.csv (docs/DRIVERS.md).

usage: .venv/bin/python -I tools/driver_ids.py                 write the file
       .venv/bin/python -I tools/driver_ids.py --check RUN ... compare it with
                                                               what runs do

It goes through the code of the dump for calls of the functions below, past the
veneers, and follows the constants that a function leaves in r0 to r2 for them. A RUN is one of tools/drivers.py's.

One line per function and ID: the driver (its module in symbols/, empty for a
function without a name there), the function, what it raises, the ID and where:

  log     an entry of the ring at 0x042f9054; the ID is its two words, of which
          a driver uses one or both to say what it is; * for one that isn't
          the same constant each time
  trace   an entry of another kind; the ID is its kind
  assert  an assertion without a text, of a driver's function; the ID is the
          address of the call, which the report of a run shows
  text    one with a source file and a line, which are the ID
"""
import argparse
import bisect
import collections
import concurrent.futures
import csv
import io
import struct
import sys
from functools import partial
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import drivers  # noqa: E402
import faults  # noqa: E402
import ledger  # noqa: E402
import options  # noqa: E402
import segments  # noqa: E402

FILE = ROOT / "docs" / "driver-ids.csv"
HEADER = "module", "function", "name", "kind", "id", "calls"
CODE = "ps", "kern", "kern_data", "user", "iram0"
RAISED = {0x0400451a: "log", 0x0400446c: "trace", 0x040044c6: "trace",
          faults.ASSERT_WITHOUT_TEXT: "assert", faults.ASSERT_AT: "text"}
SWITCH = 0x040c3310 | 1     # goes on at a case of the table behind its call (docs/HARDWARE.md)
LATE_PUSH = 0x20    # how far behind its start a function can push lr


class Call(NamedTuple):
    at: int             # with bit 0 set for Thumb
    target: int         # what it calls, past the veneers


def calls(code, data, address, wanted):
    """The Calls in data, which is at address, of the functions wanted."""
    ends = {}

    def follow(target):
        if target not in ends:
            ends[target] = code.follow(target) & ~1
        return ends[target]
    halves = struct.unpack(f"<{len(data) // 2}H", data[:len(data) & ~1])
    for i, (first, second) in enumerate(zip(halves, halves[1:])):
        if first & 0xf800 == 0xf000 and second & 0xe800 == 0xe800:      # Thumb bl or blx
            end = address + 2 * i + 4
            offset = (first & 0x7ff) << 12 | (second & 0x7ff) << 1
            target = end + offset - (offset >> 22 << 23) & 0xffffffff
            if follow(target | 1 if second & 0x1000 else target & ~3) in wanted:
                yield Call(address + 2 * i | 1, follow(target | 1 if second & 0x1000 else target & ~3))
    for i, (word,) in enumerate(struct.iter_unpack("<I", data[:len(data) & ~3])):
        if word >> 25 == 0x7d or word >> 24 & 15 == 11 and word >> 28 != 15:    # ARM blx or bl
            end = address + 4 * i + 8
            offset = (word & 0xffffff) << 2
            target = end + offset - (offset >> 25 << 26) & 0xffffffff
            if word >> 28 == 15:
                target += (word >> 23 & 2) | 1
            if follow(target) in wanted:
                yield Call(address + 4 * i, follow(target))


def constants(code, start, thumb=True):
    """What r0 to r7 hold before each instruction of the function at start,
    where every way there agrees on a constant, else None."""
    known, work = {start: (None,) * 8}, [start]
    while work:
        pc = work.pop()
        regs = list(known[pc])
        for at in (after if thumb else after_arm)(code, regs, pc):
            if abs(at - start) > faults.MAX_FUNCTION:
                continue
            old = known.get(at)
            new = tuple(regs) if old is None else tuple(r if r == o else None for r, o in zip(regs, old))
            if new != old:
                known[at] = new
                work.append(at)
    return known


def after(code, regs, pc):
    """Where a Thumb instruction goes on; regs become what it leaves."""
    c = code.number(pc, 2)
    if c >> 12 == 0b1101 and c >> 8 & 15 < 14:                  # a branch with a condition
        return [pc + 2, pc + 4 + 2 * ((c & 0xff) - ((c & 0x80) << 1))]
    if c >> 11 == 0b11100:
        return [pc + 4 + 2 * ((c & 0x7ff) - ((c & 0x400) << 1))]
    if c >> 11 == 0b11110:                                      # bl, blx
        called = code.call_before(pc + 5)
        regs[:4] = [None] * 4
        if called and called[1] == SWITCH:                      # its table is behind the call
            return [pc + 4 + 2 * n for n in code.read(pc + 5, code.number(pc + 4, 1) + 1)]
        return [pc + 4]
    if c >> 8 == 0b10111101 or c >> 7 == 0b010001110 or c >> 7 == 0b010001101 and c & 7 == 7:
        return []                                               # pop {pc}, bx, mov pc
    if c >> 7 == 0b010001111:                                   # blx to a register
        regs[:4] = [None] * 4
    else:
        step(code, regs, pc, c)
    return [pc + 2]


def after_arm(code, regs, pc):
    """The same for ARM code."""
    c = code.number(pc, 4)
    always, r = c >> 28 == 14, c >> 12 & 15
    if c >> 28 == 15 or c >> 24 & 15 == 11 or c & 0x0ffffff0 == 0x012fff30:     # blx, bl
        regs[:4] = [None] * 4
        return [pc + 4]
    if c >> 24 & 15 == 10:
        target = pc + 8 + (((c & 0xffffff) - ((c & 0x800000) << 1)) << 2)
        return [target] if always else [pc + 4, target]
    turn = c >> 7 & 30
    number = ((c & 0xff) >> turn | (c & 0xff) << 32 - turn) & 0xffffffff
    register = regs[c & 7] if c & 0xff8 == 0 else None
    kind = c >> 20 & 0xff                                       # what it does, and whether it sets flags
    if c >> 26 & 3 == 0 and kind >> 1 & 15 in (13, 15) or c >> 21 & 0x7f in (0x12, 0x14):
        first = regs[c >> 16 & 15] if c >> 16 & 15 < 8 else None
        what, n = kind >> 1 & 15, number if c >> 25 & 1 else register
        value = {13: n, 15: None if n is None else ~n & 0xffffffff,
                 2: None if None in (first, n) else first - n & 0xffffffff,
                 4: None if None in (first, n) else first + n & 0xffffffff}[what]
        written = [r]
    elif c >> 16 & 0xf7f == 0x51f:                              # ldr rd, [pc, #n]
        value, written = code.number(pc + 8 + (c & 0xfff if c >> 23 & 1 else -(c & 0xfff)), 4), [r]
    elif c >> 25 & 7 == 4:                                      # ldm; stm writes none
        value, written = None, [n for n in range(16) if c >> n & 1 and c >> 20 & 1]
    elif c >> 26 & 3 == 1 and not c >> 20 & 1 or c >> 26 & 3 == 0 and kind >> 1 & 15 in (8, 9, 10, 11) and kind & 1:
        value, written = None, []                               # str, and what only compares
    else:                                                       # any other; mul has its result elsewhere
        value, written = None, [r, c >> 16 & 15]
    for n in written:
        if n < 8:
            regs[n] = value if always else None
    return [] if always and (15 in written or c & 0x0ffffff0 == 0x012fff10) else [pc + 4]


def step(code, regs, pc, c):
    """What an instruction that is no jump leaves in the registers."""
    if c >> 11 == 0b00100:                                      # movs rd, #n
        regs[c >> 8 & 7] = c & 0xff
    elif c >> 11 == 0b01001:                                    # ldr rd, [pc, #n]
        regs[c >> 8 & 7] = code.number((pc + 4 & ~3) + 4 * (c & 0xff), 4)
    elif c >> 11 == 0b10100:                                    # add rd, pc, #n
        regs[c >> 8 & 7] = (pc + 4 & ~3) + 4 * (c & 0xff)
    elif c >> 12 == 0b0011:                                     # adds, subs rd, #n
        add_to(regs, c >> 8 & 7, regs[c >> 8 & 7], -(c & 0xff) if c >> 11 & 1 else c & 0xff)
    elif c >> 11 == 0b00011:                                    # adds, subs rd, rn, rm or #n
        n = c >> 6 & 7 if c >> 10 & 1 else regs[c >> 6 & 7]
        add_to(regs, c & 7, regs[c >> 3 & 7], None if n is None else -n if c >> 9 & 1 else n)
    elif c >> 11 == 0b00000:                                    # lsls, and movs rd, rm
        value = regs[c >> 3 & 7]
        regs[c & 7] = None if value is None else value << (c >> 6 & 31) & 0xffffffff
    elif c >> 6 == 0b0100001111:                                # mvns
        value = regs[c >> 3 & 7]
        regs[c & 7] = None if value is None else ~value & 0xffffffff
    elif c >> 6 == 0b0100001001:                                # rsbs rd, rm, #0
        add_to(regs, c & 7, 0, None if regs[c >> 3 & 7] is None else -regs[c >> 3 & 7])
    elif c >> 8 == 0b01000110:                                  # mov between any two
        if c & 0x80 == 0:
            regs[c & 7] = regs[c >> 3 & 7] if c & 0x40 == 0 else None
    else:
        for r in written(c):
            regs[r] = None


def add_to(regs, r, value, n):
    regs[r] = None if value is None or n is None else value + n & 0xffffffff


def written(c):
    """The low registers that any other Thumb instruction may write."""
    if c >> 13 == 0b000:                                        # lsrs, asrs
        return [c & 7]
    if c >> 10 == 0b010000:                                     # the logic; tst, cmp and cmn write none
        return [] if c >> 6 & 15 in (8, 10, 11) else [c & 7]
    if c >> 12 == 0b0101 or c >> 13 == 0b011 or c >> 12 == 0b1000:  # loads and stores
        load = c >> 9 & 7 >= 3 if c >> 12 == 0b0101 else c >> 11 & 1
        return [c & 7] if load else []
    if c >> 11 == 0b10011 or c >> 12 == 0b1010:                 # ldr from the stack, an address
        return [c >> 8 & 7]
    if c >> 9 == 0b1011110 or c >> 11 == 0b11001:               # pop, ldm
        return [r for r in range(8) if c >> r & 1]
    return []


class Functions:
    """Where the functions are, and the ledger's rows for them."""

    def __init__(self, code, rows):
        self.code = code
        # the code in internal SRAM has its rows under iram:
        places = ((*segments.split(r.address), r) for r in rows if r.kind != "label")
        self.rows = {address: r for program, address, r in places if program in ("", "iram")}
        self.starts = code.starts = sorted(self.rows)

    def at(self, place):
        """(start of the function a place is in, its row or None)"""
        found = self.code.prologue(place)
        start = found[0] & ~1 if found else place & ~1
        before = bisect.bisect_right(self.starts, start) - 1
        # with no push found, the segment starts too close before
        if before >= 0 and start - self.starts[before] <= (LATE_PUSH if found else faults.MAX_FUNCTION) \
                and (not place & 1 or start in constants(self.code, self.starts[before])):
            start = self.starts[before]
        return start, self.rows.get(start)


def text(code, address):
    raw = code.read(address, 200).split(b"\0")[0] if address else b""
    return raw.decode("ascii", "replace").replace("\\", "/").rsplit("/", 1)[-1]


def table(parts, rows, modules):
    """The lines of docs/driver-ids.csv."""
    def read(address, size):
        for part in parts:
            if part.address <= address < part.address + len(part.data):
                return part.data[address - part.address:][:size]
        return b""
    code = faults.Code(read)
    functions = Functions(code, rows)
    found, known = collections.defaultdict(list), {}
    for part in parts:
        if part.name not in CODE:
            continue
        for at, target in calls(code, part.data, part.address, RAISED):
            start, row = functions.at(at)
            module = drivers.TASKS.get(start, row.module) if row else ""
            name, kind = row.name if row else "", RAISED[target]
            if start in RAISED or kind in ("assert", "text") and module not in modules:
                continue
            if start not in known:
                known[start] = constants(code, start, at & 1)
            r0, r1, r2 = known[start].get(at & ~1, (None,) * 3)[:3]
            if kind == "text":
                shown = f"{text(code, r1) or '?'}:{'?' if r2 is None else r2}"
            elif kind == "assert":
                shown = ""
            else:
                shown = " ".join("*" if r is None else f"0x{r:x}" for r in ((r0, r1) if kind == "log" else (r0,)))
            found[module, start, name, kind, shown].append(at & ~1)
    return [(module, f"0x{start:08x}", name, kind, shown, " ".join(f"0x{at:08x}" for at in sorted(places)))
            for (module, start, name, kind, shown), places in sorted(found.items())]


def render(lines):
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerows([HEADER, *lines])
    return out.getvalue()


def load(path=FILE):
    """Every call the file has: its address -> (kind, ID)."""
    with open(path, newline="", encoding="utf-8") as file:
        return {int(at, 16): (row["kind"], row["id"]) for row in csv.DictReader(file) for at in row["calls"].split()}


def raised(name):
    """What the run of that name raises: {(where it was called, kind, r0)}."""
    seen = set()
    code = []

    def noted(self, kind, uc, address, size, _):
        if self.first_stage or self.rom_at_zero:
            return
        if not code:
            code.append(faults.Code(self.read_code))
        call = code[0].call_before(self.reg(drivers.arm.UC_ARM_REG_LR))
        if call:
            seen.add((call[0], kind, self.reg(drivers.arm.UC_ARM_REG_R0)))

    def watch(machine):
        for address, kind in RAISED.items():
            machine.uc.hook_add(drivers.UC_HOOK_CODE, machine._guard(partial(noted, machine, kind)),
                                begin=address, end=address)
    drivers.run(name, {}, watch)
    return seen


def compare(listed, seen, name):
    """The problems with what a run raised, as texts."""
    problems = []
    for at, kind, r0 in sorted(seen):
        if at not in listed:
            if kind in ("log", "trace"):
                problems.append(f"{name}: 0x{at:08x} raises {kind} 0x{r0:x}, which isn't listed")
        elif listed[at][0] != kind or kind in ("log", "trace") and listed[at][1].split()[0] not in ("*", f"0x{r0:x}"):
            problems.append(f"{name}: 0x{at:08x} raises {kind} 0x{r0:x}, not {' '.join(listed[at])}")
    return problems


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--check", nargs="+", metavar="RUN")
    args = p.parse_args()
    if not args.check:
        lines = table(segments.load(options.default_dump()), ledger.load(), drivers.MODULES)
        FILE.write_text(render(lines), encoding="utf-8")
        count = collections.Counter()
        for *_, kind, _, places in lines:
            count[kind] += len(places.split())
        print(f"{FILE.relative_to(ROOT)}: " + ", ".join(f"{n} calls of {kind}" for kind, n in sorted(count.items())))
        return
    listed, problems, places = load(), [], set()
    with concurrent.futures.ProcessPoolExecutor(max_workers=4) as pool:
        for name, seen in zip(args.check, pool.map(raised, args.check)):
            problems += compare(listed, seen, name)
            places |= {at for at, *_ in seen if at in listed}
    print(*problems, f"{len(places)} of {len(listed)} places ran, {len(problems)} problems", sep="\n")
    sys.exit(bool(problems))


if __name__ == "__main__":
    main()
