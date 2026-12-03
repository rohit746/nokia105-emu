#!/usr/bin/env python3
"""Every track of issue #5, measured: how much of the firmware is known.

usage: .venv/bin/python -I tools/tracks.py             (make tracks)
           build a new Ghidra project from your dump, measure it, print the
           tracks and write docs/tracks.json, which the progress page shows
       .venv/bin/python -I tools/tracks.py --project P.gpr
           measure this project instead; prints only
       .venv/bin/python -I tools/tracks.py build P.gpr
           build the project once and keep it; P.gpr must not exist yet

Needs GHIDRA_HOME, the directory of Ghidra 12.1.4, dump/unpacked
(docs/DUMPING.md) and about ten minutes. Run one at a time.

The project is all that Ghidra's analysis makes of the firmware and the
blocks that run in the scenarios of tests/regress.py; work done by hand in
another project doesn't count, since nobody could measure it again. It is
built until two builds agree: Ghidra's analysis is not always the same. What a
track counts is said in progress.track_rows(). docs/tracks.json holds counts
and addresses, nothing of the firmware itself.
"""
import argparse
import bisect
import collections
import json
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import coverage  # noqa: E402
import dsp_extract  # noqa: E402
import headless  # noqa: E402
import ledger  # noqa: E402
import options  # noqa: E402
import progress  # noqa: E402
import segments  # noqa: E402

PROCESSOR = "ARM:LE:32:v5t"
# Not the phone's flags (docs/HARDWARE.md), but those of the baseline: what
# Ghidra finds depends on them, so changing them changes the numbers. The first
# segment, ps, keeps the rwx of Ghidra's raw import for the same reason.
FLAGS = {"kern_data": "rw"}
BSS = 0x04309190, 0x93b04   # cleared at startup: flash 0x2d748
IO = [(0x20000000, 0x1000000), (0x30000000, 0x10000), (0x69000000, 0x1000), (0x80000000, 0x8000000),
      (0x88000000, 0x8000000), (0x90000000, 0x100000)]
BUILDS = 5                  # at most
CODE = "ps", "kern", "user"     # the segments Code discovery counts


# the project

def plan(parts, blocks, folder):
    """The lines tools/ghidra/Build.java reads."""
    letters = [(segments.PF_R, "r"), (segments.PF_W, "w"), (segments.PF_X, "x")]
    lines = [("first", parts[0].name)]
    for s in parts[1:]:
        flags = FLAGS.get(s.name) or "".join(letter for bit, letter in letters if s.flags & bit)
        lines.append(("bytes", s.name, hex(s.address), flags, folder / s.name))
    lines.append(("blank", "bss", hex(BSS[0]), "rw", hex(BSS[1])))
    lines += [("blank", f"io_{address:08x}", hex(address), "rwv", hex(size)) for address, size in IO]
    lines += [("run", hex(address), thumb, size) for address, thumb, size in blocks
              if any(s.address <= address < s.address + len(s.data) for s in parts)]
    return "".join("\t".join(map(str, line)) + "\n" for line in lines)


def build(project, parts, blocks):
    if project.exists() or project.with_suffix(".rep").exists():
        raise SystemExit(f"{project} is already there")
    project.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for s in parts[1:]:
            (folder / s.name).write_bytes(s.data)
        (folder / ledger.MAIN).write_bytes(parts[0].data)   # the file names the program
        (folder / "plan").write_text(plan(parts, blocks, folder))
        headless.run(project, "-import", folder / ledger.MAIN, "-loader", "BinaryLoader", "-processor", PROCESSOR,
                     "-cspec", "default", "-preScript", "Build.java", folder / "plan", folder / "built",
                     answer=folder / "built", write=True)


class Stats(NamedTuple):
    segments: dict      # name -> [address, size, bytes of code, bytes of data, functions]
    bodies: dict        # function -> [(first, last address)]
    registers: dict     # register -> the functions that read or write it
    counts: dict


def parse_stats(text):
    """What tools/ghidra/Stats.java wrote."""
    stats = Stats({}, collections.defaultdict(list), collections.defaultdict(set), {})
    for line in text.splitlines():
        what, *f = line.split("\t")
        if what == "segment":
            stats.segments[f[0]] = [int(f[1], 16), *map(int, f[2:])]
        elif what == "body":
            entry, first, last = (int(x, 16) for x in f)
            stats.bodies[entry].append((first, last))
        elif what == "io":
            stats.registers[int(f[0], 16)].add(int(f[1], 16))
        else:
            stats.counts[f[0]] = int(f[1])
    return stats


def agreed(builds):
    """The first statistics that come out of two builds. 3 builds of 74 were
    different: a switch's cases were missing from a function's body in the two
    that were looked at, not the same function in both. The cause is open."""
    seen = []
    for stats in builds:
        if stats in seen:
            return stats
        seen.append(stats)
    raise SystemExit(f"no two of {len(seen)} builds agree")


def ask(project):
    with tempfile.TemporaryDirectory() as tmp:
        answer = Path(tmp) / "stats"
        headless.run(project, "-process", ledger.MAIN, "-noanalysis", "-postScript", "Stats.java", answer, answer=answer)
        return parse_stats(answer.read_text())


# counting

def executed(bodies, blocks):
    """(functions a block starts in, how many blocks are in no function)"""
    ranges = sorted((first, last, entry) for entry, body in bodies.items() for first, last in body)
    starts = [first for first, _, _ in ranges]
    ran, outside = set(), 0
    for address, *_ in blocks:
        i = bisect.bisect(starts, address) - 1
        if i >= 0 and address <= ranges[i][1]:
            ran.add(ranges[i][2])
        else:
            outside += 1
    return ran, outside


def understood(bodies, rows):
    """(level -> functions with a row of that level, rows that match no
    function), of the ledger's functions in the main program."""
    levels, strays = dict.fromkeys(ledger.LEVELS, 0), []
    for row in rows:
        if row.program != ledger.MAIN or row.kind == "label":
            continue
        if row.key[1] in bodies:
            levels[row.level] += 1
        else:
            strays.append(row.address)
    return levels, strays


def registers_in_code(registers):
    """block -> [registers, functions] of the code Ghidra found."""
    blocks = collections.defaultdict(lambda: (set(), set()))
    for address, functions in registers.items():
        if address not in progress.DSP_RAM:
            regs, users = blocks[progress.block_of(address)[0]]
            regs.add(address & ~3)
            users |= functions
    return {name: [len(regs), len(users)] for name, (regs, users) in sorted(blocks.items())}


def count(stats, blocks, rows, dsp_words, flash_size):
    """What docs/tracks.json holds."""
    ran, outside = executed(stats.bodies, blocks)
    levels, strays = understood(stats.bodies, rows)
    parts = {}
    for name, (address, size, code, data, functions) in stats.segments.items():
        parts[name] = dict(size=size, code=code, data=data, functions=functions,
                           executed=sum(address <= entry < address + size for entry in ran))
    return dict(source=progress.tracks_digest(), flash=flash_size,
                defined=sum(parts[n]["code"] + parts[n]["data"] for n in CODE), size=sum(parts[n]["size"] for n in CODE),
                functions=len(stats.bodies), executed=len(ran), blocks=len(blocks), blocks_outside=outside,
                levels=levels, strays=strays, dsp_words=dsp_words, segments=parts,
                registers_in_code=registers_in_code(stats.registers), **stats.counts)


# printing

def table(head, rows):
    rows = [[f"{v:,}" if isinstance(v, int) else v for v in row] for row in [head, *rows]]
    widths = [max(map(len, column)) for column in zip(*rows)]
    return ["  " + "  ".join(v.ljust(w) if i == 0 else v.rjust(w) for i, (v, w) in enumerate(zip(row, widths))).rstrip()
            for row in rows]


def report(found, data, now):
    s = progress.summary(data, now)
    lines = []
    for row in progress.track_rows(found, s):
        lines.append(f"{row.track:15} {progress.track_number(row):>33}  {row.note or row.counts}")
    lines += ["", "Code discovery and execution, by segment"]
    lines += table(["", "bytes", "code", "data", "defined", "functions", "executed"],
                   [[name, p["size"], p["code"], p["data"], f"{progress.percent(p['code'] + p['data'], p['size']):.1f}%",
                     p["functions"], p["executed"]] for name, p in found["segments"].items()])
    elsewhere = found["functions"] - sum(p["functions"] for p in found["segments"].values())
    lines += [f"  functions in none of these: {elsewhere:,}",
              f"  executed blocks: {found['blocks']:,}, of them in no function: {found['blocks_outside']:,}",
              "  not counted as executed: the boot ROM and the internal SRAM (iram0, iram2), whose code depends on the stage (#18)",
              f"  indirect calls: {found['indirect_calls']:,}; errors noted by Ghidra: {found['errors']:,}",
              f"  decompiler: {found['decompiled']:,} of a sample of {found['decompiler_sample']:,} functions came out, "
              f"{found['decompiled_warnings']:,} with warnings, {found['decompiled_bad_data']:,} with bad data",
              "", "Understanding, by level"]
    lines += [f"  {level}: {n:,}" for level, n in found["levels"].items()]
    lines += [f"  rows of the ledger that match no function: {', '.join(found['strays']) or 'none'}", "",
              "Registers, by block"]
    blocks = progress.by_block(data, now)
    rows = []
    for name in [*blocks, *sorted(found["registers_in_code"].keys() - blocks.keys())]:
        states = collections.Counter(state for _, state, _ in blocks.get(name, []))
        rows.append([name, sum(states.values()), *(states[k] for k in (progress.MODELLED, progress.STUBBED, progress.STORAGE)),
                     *found["registers_in_code"].get(name, (0, 0))])
    lines += table(["", "touched", "modelled", "stubbed", "storage", "in code", "by functions"], rows)
    enabled, driven = (data["interrupts"][k] for k in ("enabled", "driven"))
    lines += ["", "Interrupts enabled without a model: " + ", ".join(
        f"{n} {progress.IRQ_NAMES.get(n, '?')}" for n in enabled if n not in driven)]
    return "\n".join(lines)


def build_and_ask(parts, blocks):
    with tempfile.TemporaryDirectory() as tmp:
        project = Path(tmp) / "nokia.gpr"
        build(project, parts, blocks)
        return ask(project)


def main():
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0])
    p.add_argument("--project", type=Path, metavar="P.gpr", help="measure this project instead of a new one")
    sub = p.add_subparsers(dest="command")
    sub.add_parser("build", help="build the project to keep it").add_argument("out", type=Path, metavar="P.gpr")
    args = p.parse_args()
    if args.command and args.project:
        p.error("--project is for measuring")
    if args.project and not args.project.exists():
        p.error(f"{args.project} not found")
    headless.ghidra_home()
    dump = options.default_dump()
    parts = segments.load(dump)
    if args.command == "build":
        build(args.out.resolve(), parts, coverage.scenarios())
        return
    data, now, blocks = progress.measure_all(), progress.handled_now(), coverage.scenarios()
    program = dsp_extract.extract("--dump", str(dump))
    stats = ask(args.project.resolve()) if args.project else agreed(build_and_ask(parts, blocks) for _ in range(BUILDS))
    found = count(stats, blocks, ledger.load(), len(program) // 2, (dump / "flash.bin").stat().st_size)
    print(report(found, data, now))
    if not args.project:
        progress.TRACKS.write_text(json.dumps(found, indent=2) + "\n")


if __name__ == "__main__":
    main()
