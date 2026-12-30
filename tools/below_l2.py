#!/usr/bin/env python3
"""What the ledger doesn't explain yet: the functions of the main program
without a row at L2 or L3, in address ranges.

usage: .venv/bin/python -I tools/below_l2.py [--counts] [RANGE ...]

    RANGE    0x8000-0xbfff    from the first address to the last
             0x8000-          to the end of its segment
             ps               a segment
             core             the parts of the user interface's core (docs/ui-core.csv, docs/UI-CORE.md)
             calendar         the stretches of a module of user (docs/modules.csv, docs/MODULES.md)
             without any: ps and kern

One line for each function: its address, the bytes of its body, whether a
scenario of tests/regress.py executes it (ran), and what its row has: level,
module and name. Then the counts for each segment, all ranges together. --counts
prints only those.

The functions come from the build that make tracks keeps (tools/buildcache.py)
and the levels from symbols/ as it is now, so a row counts as soon as it is
written, without Ghidra. When no build of these very inputs is kept, as after any
change of the ledger, the newest one kept by any worktree is used, and a note
says so: a function that only a row added since starts, or another branch's row,
can then be missing or too many. For the numbers of a pull request run make
tracks first; with GHIDRA_HOME set as for that, the note is gone.

It prints addresses, sizes, counts and our own names: nothing of the firmware.
"""
import argparse
import csv
import re
import sys
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import buildcache  # noqa: E402
import headless  # noqa: E402
import ledger  # noqa: E402
import modules  # noqa: E402
import options  # noqa: E402
import tracks  # noqa: E402

DEFAULT = "ps", "kern"
CORE = modules.CORE
RANGE = re.compile(r"(0x[0-9a-f]{1,8})-(0x[0-9a-f]{1,8})?", re.IGNORECASE)
HEAD = "", "functions", "below L2", "bytes", "executed"


class Function(NamedTuple):
    address: int
    size: int           # bytes of its body
    segment: str
    ran: bool
    row: ledger.Row | None

    @property
    def below(self):
        return not (self.row and self.row.kind != "label" and self.row.level in ("L2", "L3"))


def core(path=CORE):
    """The RANGEs of the user interface's core: from the first function of a
    part to the last one."""
    with open(path, newline="") as f:
        return [f"{row['first']}-{row['last']}" for row in csv.DictReader(f)]


def named(name, parts):
    """The RANGEs a word on the command line stands for: the core's, those of a
    module of user, or just this one. A segment's name goes first."""
    if any(s.name == name for s in parts):
        return [name]
    if name == "core":
        return core()
    return [f"0x{s.first:08x}-0x{s.last:08x}" for s in modules.stretches(core=None) if s.module == name] or [name]


def asked(text, parts):
    """(start, end) of a RANGE; the end is not in it."""
    segment = next((s for s in parts if s.name == text), None)
    if segment:
        return segment.address, segment.address + len(segment.data)
    m = RANGE.fullmatch(text)
    if not m:
        raise SystemExit(f"{text!r} is no segment, no module of user and no range like 0x8000-0xbfff")
    start = int(m[1], 16)
    segment = next((s for s in parts if s.address <= start < s.address + len(s.data)), None)
    if not segment:
        raise SystemExit(f"{text}: 0x{start:08x} is in no segment")
    end = int(m[2], 16) + 1 if m[2] else segment.address + len(segment.data)
    if end <= start:
        raise SystemExit(f"{text} ends before it starts")
    return start, end


def functions(stats, blocks, rows, parts, ranges):
    """The functions of the build that start in one of the ranges, sorted."""
    ran, _ = tracks.executed(stats.bodies, blocks)
    known = {row.key[1]: row for row in rows if row.program == ledger.MAIN}
    return [Function(entry, sum(last - first + 1 for first, last in body),
                     next((s.name for s in parts if tracks.inside([s], entry)), "-"), entry in ran, known.get(entry))
            for entry, body in sorted(stats.bodies.items()) if any(start <= entry < end for start, end in ranges)]


def strays(stats, rows, ranges):
    """The ledger's functions in the ranges that the build doesn't have."""
    return [row for row in rows if row.program == ledger.MAIN and row.kind != "label" and row.key[1] not in stats.bodies
            and any(start <= row.key[1] < end for start, end in ranges)]


def lines(found):
    for f in found:
        if f.below:
            r = f.row
            said = f"{'label' if r.kind == 'label' else r.level} {r.module} {r.name}".rstrip() if r else "no row"
            yield f"0x{f.address:08x} {f.size:6} {'ran' if f.ran else '-':3}  {said}"


def counts(found):
    """The table: a line for each segment, and one for all."""
    def line(name, some):
        below = [f for f in some if f.below]
        return [name, len(some), len(below), sum(f.size for f in below), sum(f.ran for f in below)]
    names = list(dict.fromkeys(f.segment for f in found))
    return "\n".join(tracks.table(HEAD, [*(line(n, [f for f in found if f.segment == n]) for n in names), line("all", found)]))


def newest():
    """The main program's build used last by any worktree, or None."""
    start = f"prog-{ledger.MAIN}-"
    for path in sorted(buildcache.folder().glob(f"{start}*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        text = buildcache.load_program(ledger.MAIN, path.stem.removeprefix(start))
        if text:
            return text
    return None


def build(program, runs, dump):
    """(Stats of the kept build of the main program, whether its inputs are
    those of now)."""
    try:
        name = buildcache.program_key(program, *runs, dump, ledger.SYMBOLS, headless.ghidra_home())
    except SystemExit:      # without Ghidra nobody can tell whether it is the same
        name = None
    text = name and buildcache.load_program(ledger.MAIN, name)
    kept = text or newest()
    if not kept:
        raise SystemExit("no build is kept: run make tracks first")
    return tracks.parse_stats(kept), bool(text)


def main():
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0])
    p.add_argument("ranges", nargs="*", metavar="RANGE", default=DEFAULT,
                   help="0x8000-0xbfff, 0x8000-, a segment, core or a module of user (default: ps kern)")
    p.add_argument("--counts", action="store_true", help="print only the counts")
    args = p.parse_args()
    dump = options.default_dump()
    program = tracks.main_program(dump)
    ranges = [asked(text, program.parts) for name in args.ranges for text in named(name, program.parts)]
    rows = ledger.load()
    runs, _ = tracks.cached_runs(dump)
    stats, same = build(program, runs, dump)
    found = functions(stats, runs[0][ledger.MAIN], rows, program.parts, ranges)
    if not args.counts:
        print("\n".join([*lines(found), ""]))
    print(counts(found))
    if not same:
        print("note: no build of these very inputs is kept (or GHIDRA_HOME is not set), so the functions are those of the"
              " newest one: run make tracks for the numbers of a pull request", file=sys.stderr)
    for row in strays(stats, rows, ranges):
        print(f"note: {row.address} {row.name} is a function in the ledger, but not in this build", file=sys.stderr)


if __name__ == "__main__":
    main()
