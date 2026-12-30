#!/usr/bin/env python3
"""Which module a function of the user segment belongs to: docs/modules.csv, the
stretches of code outside the user interface's core, and docs/ui-core.csv, those of
the core (docs/MODULES.md).

usage: .venv/bin/python -I tools/modules.py [MODULE|ADDRESS ...]    the modules, or the stretches of some
       .venv/bin/python -I tools/modules.py check                   compare the table with the firmware
       .venv/bin/python -I tools/modules.py write                   write the column crossing

The linker keeps the functions of an object file together, so a border between
two of them is a place that nothing private to a file crosses. What crosses it,
the column crossing of a stretch, is counted at its first function:

- a call or a literal that goes from a function at most NEAR functions before the
  border to one behind it, or back, both at most NEAR apart;
- a word in RAM or in the segment's data that two functions at most NEAR apart
  have in their literals, and no more than SHARED functions in all.

The functions are the ledger's, without the jump stubs, so this needs the dump
(docs/DUMPING.md), but not Ghidra. It prints addresses, counts and our own names.
"""
import argparse
import bisect
import collections
import csv
import io
import re
import struct
import sys
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import ledger  # noqa: E402
import options  # noqa: E402
import segments  # noqa: E402
import tracks  # noqa: E402

TABLE = ROOT / "docs/modules.csv"
CORE = ROOT / "docs/ui-core.csv"
SEGMENT = "user"
HEAD = "module", "first", "last", "crossing", "what"
NEAR = 60
SHARED = 40


class Stretch(NamedTuple):
    module: str
    first: int
    last: int
    crossing: int | None    # None in the core
    what: str


def stretches(table=TABLE, core=CORE):
    """All stretches, by address; those of the core have the module "core"."""
    with open(table, newline="") as f:
        found = [Stretch(r["module"], int(r["first"], 16), int(r["last"], 16), int(r["crossing"]), r["what"])
                 for r in csv.DictReader(f)]
    if core:
        with open(core, newline="") as f:
            found += [Stretch("core", int(r["first"], 16), int(r["last"], 16), None, f"{r['part']}: {r['what']}")
                      for r in csv.DictReader(f)]
    return sorted(found, key=lambda s: s.first)


def text(found):
    """docs/modules.csv with these stretches."""
    out = io.StringIO()
    write = csv.writer(out, lineterminator="\n")
    write.writerow(HEAD)
    write.writerows((s.module, f"0x{s.first:08x}", f"0x{s.last:08x}", s.crossing, s.what) for s in found if s.module != "core")
    return out.getvalue()


def functions(rows, segment):
    """address -> row of the segment's functions, without the jump stubs, sorted."""
    stubs = set(tracks.veneers([segment]))
    return {r.key[1]: r for r in sorted(rows, key=lambda r: r.key) if r.program == ledger.MAIN and r.kind != "label"
            and tracks.inside([segment], r.key[1]) and r.key[1] not in stubs}


def problems(found, known):
    """What is wrong with the stretches, for these functions."""
    said, before = [], None
    for s in found:
        for end in s.first, s.last:
            if end not in known:
                said.append(f"0x{end:08x}: the stretch of {s.module} ends at no function")
        if s.last < s.first or before and s.first <= before.last:
            said.append(f"0x{s.first:08x}: the stretch of {s.module} isn't after the one before it")
        before = s
    firsts = [s.first for s in found]
    for address in known:
        at = bisect.bisect_right(firsts, address) - 1
        if at < 0 or found[at].last < address:
            said.append(f"0x{address:08x}: the function is in no stretch")
    return said


def references(address, end, thumb, segment):
    """(targets of the calls, words of the literals) of the code of a function,
    which goes on to end. A literal between two functions can look like a call,
    so only a target where a function starts counts."""
    calls, words, data = [], [], segment.data
    at = lambda a: a - segment.address      # noqa: E731
    if thumb:
        code = struct.unpack_from(f"<{(end - address) // 2}H", data, at(address))
        for i, half in enumerate(code):
            here = address + 2 * i
            if half & 0xf800 == 0x4800:
                words.append((here + 4 & ~3) + 4 * (half & 0xff))
            elif half & 0xf800 == 0xf000 and i + 1 < len(code) and code[i + 1] & 0xe800 == 0xe800:
                far = ((half & 0x7ff) << 12 | (code[i + 1] & 0x7ff) << 1) - ((half & 0x400) << 13)
                target = here + 4 + far
                calls.append(target if code[i + 1] & 0x1000 else target & ~3)
    else:
        for i, word in enumerate(struct.unpack_from(f"<{(end - address) // 4}I", data, at(address))):
            here = address + 4 * i
            if word & 0x0f7f0000 == 0x051f0000:
                words.append(here + 8 + (1 if word & 0x00800000 else -1) * (word & 0xfff))
            elif word >> 25 & 7 == 5:
                calls.append(here + 8 + (((word & 0xffffff) ^ 0x800000) - 0x800000) * 4)
    return calls, [struct.unpack_from("<I", data, at(w))[0] for w in words if address <= w and at(w) + 4 <= len(data)]


def crossings(known, parts):
    """function -> how much crosses the border right before it."""
    segment = next(s for s in parts if s.name == SEGMENT)
    order = list(known)
    place = {address: i for i, address in enumerate(order)}
    stubs = {at: struct.unpack_from("<I", s.data, at + 4 - s.address)[0] & ~1 for s in parts for at in tracks.veneers([s])
             if at + 8 <= s.address + len(s.data)}
    crossed, users = [0] * (len(order) + 1), collections.defaultdict(set)

    def link(a, b):
        if abs(a - b) <= NEAR:
            crossed[min(a, b) + 1] += 1
            crossed[max(a, b) + 1] -= 1

    for i, address in enumerate(order):
        end = order[i + 1] if i + 1 < len(order) else segment.address + len(segment.data)
        calls, words = references(address, min(end, address + 0x4000), known[address].kind == "thumb", segment)
        for target in calls:
            for _ in range(3):
                target = stubs.get(target, target)
            if target in place:
                link(i, place[target])
        for word in words:
            target = stubs.get(word & ~1, word & ~1)
            if target in place:
                link(i, place[target])
            elif tracks.inside(parts, word) and not 0 <= word - address < end - address or 0x04000000 <= word < 0x04400000:
                users[word].add(i)
    for some in users.values():
        if len(some) <= SHARED:
            some = sorted(some)
            for a, b in zip(some, some[1:]):
                link(a, b)
    total, found = 0, {}
    for i, address in enumerate(order):
        total += crossed[i]
        found[address] = total
    return found


def show(found, known, asked):
    """A line for each module, or for each stretch of those asked for."""
    if not asked:
        by = collections.defaultdict(list)
        for s in found:
            by[s.module].append(s)
        rows = []
        for module, own in sorted(by.items()):
            levels = collections.Counter(r.level for a, r in known.items() if any(s.first <= a <= s.last for s in own))
            rows.append([module, len(own), levels.total(), *(levels[level] for level in ("L1", "L2", "L3"))])
        rows.append(["all", *(sum(column) for column in zip(*(r[1:] for r in rows)))])
        return tracks.table(("", "stretches", "functions", "L1", "L2", "L3"), rows)
    lines = []
    for s in found:
        if any(s.module == a or re.fullmatch("0x[0-9a-f]{8}", a) and s.first <= int(a, 16) <= s.last for a in asked):
            lines.append(f"0x{s.first:08x}-0x{s.last:08x} {sum(s.first <= a <= s.last for a in known):5}  {s.module}: {s.what}")
    if not lines:
        raise SystemExit(f"{' '.join(asked)}: no stretch")
    return lines


def main():
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0])
    p.add_argument("asked", nargs="*", metavar="MODULE|ADDRESS|check|write", help="without any: the modules")
    asked = p.parse_args().asked
    parts = segments.load(options.default_dump())
    known = functions(ledger.load(), next(s for s in parts if s.name == SEGMENT))
    found = stretches()
    if asked not in (["check"], ["write"]):
        print("\n".join(show(found, known, asked)))
        return
    ledger.stop_on(problems(found, known))
    counted = crossings(known, parts)
    wanted = text(s._replace(crossing=counted[s.first]) for s in found)
    if asked == ["write"]:
        TABLE.write_text(wanted)
    elif TABLE.read_text() != wanted:
        raise SystemExit("docs/modules.csv isn't what the firmware has: tools/modules.py write makes the column crossing")
    print(f"{len(known):,} functions of {SEGMENT} are in {len(found)} stretches, {sum(s.module != 'core' for s in found)} outside the core")


if __name__ == "__main__":
    main()
