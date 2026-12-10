#!/usr/bin/env python3
"""What is still undefined in the main program, by segment and by what is
known of it: the bytes Code discovery (issue #22) has yet to classify.

usage: .venv/bin/python -I tools/gaps_report.py P.gpr
           P.gpr: a project that tools/tracks.py built (make rebuild)
       .venv/bin/python -I tools/gaps_report.py P.gpr --ranges FILE
           and every undefined range, its segment and kind, in FILE

Needs GHIDRA_HOME (tools/headless.py) and the dump; the scenarios come from
tools/buildcache.py when nothing they depend on changed. It opens the project
read-only and changes nothing in it. It prints sizes and counts, and FILE has
addresses and sizes: nothing of the firmware.

Each undefined byte of ps, kern, kern_data and user gets the first kind that
holds, in this order:

  image     in what the first boot stage's table copies to run elsewhere
            (tools/tracks.py, images()): boot1's code and data
  copied    the runs read it, but only by instructions that also read code
            that ran, in the scenarios or the extra runs: a copy or a
            checksum (tools/gaps.py, data_reads())

and then the rest of its gap, a range of undefined bytes, the first of:

  zeros     the rest of the gap is all zeros
  flow      a function's flow goes into the gap: a jump, a call, or an
            instruction that doesn't end it
  referred  a function or defined data refers to an address in the gap
  pointed   a word outside code, in a segment but rsrc, points into the
            gap (0x10000 or more)
  push      a push of lr is in the gap, at an address of its mode
  blob      the gap is BLOB bytes or more, and none of the above
  none      nothing of the above
"""
import argparse
import bisect
import collections
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gaps  # noqa: E402
import headless  # noqa: E402
import ledger  # noqa: E402
import tracks  # noqa: E402
import options  # noqa: E402  (tracks puts the repository's root on the path)

SEGMENTS = "ps", "kern", "kern_data", "user"    # kern_data is printed apart: Code discovery doesn't count it
KINDS = "image", "copied", "zeros", "flow", "referred", "pointed", "push", "blob", "none"
BLOB = 1024


def copied(reads, blocks):
    """The bytes that the runs read only by instructions that also read code
    that ran: no instruction that reads data alone reads them."""
    return {byte for _, _, address, size in reads for byte in range(address, address + size)} - \
        gaps.read_as_data(reads, blocks)


def pushes(image, start, end):
    """Whether a push of lr starts in [start, end), at an address of its mode."""
    data = image.read(start, end - start)
    for at in range(start & 1, len(data) - 1, 2):
        if data[at + 1] == 0xb5:
            return True
    for at in range(-start & 3, len(data) - 3, 4):
        if struct.unpack_from("<I", data, at)[0] & 0xffff4000 == 0xe92d4000:
            return True
    return False


def pointers(parts, listing):
    """The values of the words outside code in the segments but rsrc, of
    0x10000 or more, sorted."""
    code = gaps.Units(listing.code)
    found = set()
    for s in parts:
        if s.name == "rsrc":
            continue
        for i, (value,) in enumerate(struct.iter_unpack("<I", s.data[:len(s.data) & ~3])):
            at = s.address + 4 * i
            if value >= gaps.NUMBERS and code.at(at) is None and code.at(at + 2) is None:
                found.add(value & ~1)
    return sorted(found)


def overlap(ranges, start, end):
    """The parts of sorted, separate (a, b) that lie in [start, end)."""
    i = max(bisect.bisect(ranges, (start, start)) - 1, 0)
    found = []
    for a, b in ranges[i:]:
        if a >= end:
            break
        if b > start:
            found.append((max(a, start), min(b, end)))
    return found


def classify(parts, listing, reads=(), blocks=(), images=()):
    """[(start, end, segment, kind)] of every undefined range of the segments,
    as the module's docstring says. reads and blocks as coverage.runs() has
    them for the main program; images: (start, end) copied elsewhere."""
    image = gaps.Image(parts)
    by_copy = gaps.merged((byte, byte + 1) for byte in copied(reads, blocks))
    images = gaps.merged(images)
    refs, flows, words = sorted(listing.refs), sorted(listing.flows), pointers(parts, listing)

    def any_in(values, start, end):
        i = bisect.bisect_left(values, start)
        return i < len(values) and values[i] < end
    found = []
    for start, end in gaps.gaps(parts, listing, SEGMENTS):
        segment = image.segment(start).name
        found += [(a, b, segment, "image") for a, b in overlap(images, start, end)]
        rest = gaps.without((start, end), images)
        found += [(a, b, segment, "copied") for r in rest for a, b in overlap(by_copy, *r)]
        pieces = [piece for r in rest for piece in gaps.without(r, by_copy)]
        if not pieces:
            continue
        if not any(any(image.read(a, b - a)) for a, b in pieces):
            kind = "zeros"
        elif any_in(flows, start, end):
            kind = "flow"
        elif any_in(refs, start, end):
            kind = "referred"
        elif any_in(words, start, end):
            kind = "pointed"
        elif pushes(image, start, end):
            kind = "push"
        elif end - start >= BLOB:
            kind = "blob"
        else:
            kind = "none"
        found += [(a, b, segment, kind) for a, b in pieces]
    return sorted(found)


def totals(ranges):
    """segment -> kind -> bytes"""
    found = collections.defaultdict(collections.Counter)
    for start, end, segment, kind in ranges:
        found[segment][kind] += end - start
    return found


def render(ranges):
    """The table of bytes by segment and kind, and the total of ps, kern and
    user."""
    by = totals(ranges)
    rows = [[name, *(by[name][k] for k in KINDS), sum(by[name].values())] for name in SEGMENTS]
    counted = [r for r in rows if r[0] in tracks.CODE]
    rows.append(["ps+kern+user", *(sum(r[i] for r in counted) for i in range(1, len(KINDS) + 2))])
    return "\n".join(tracks.table(["undefined", *KINDS, "all"], rows))


def listing_of(project):
    """The listing tools/ghidra/Grow.java writes of the main program, with no
    plan: what the project has, unchanged."""
    with tempfile.TemporaryDirectory() as tmp:
        plan, out = Path(tmp) / "plan", Path(tmp) / "listing"
        plan.write_text("")
        headless.run(project, "-process", ledger.MAIN, "-noanalysis", "-postScript", "Grow.java", plan, out, answer=out)
        return gaps.parse(out.read_text())


def main():
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0])
    p.add_argument("project", type=Path, metavar="P.gpr")
    p.add_argument("--ranges", type=Path, metavar="FILE", help="write every undefined range there")
    args = p.parse_args()
    if not args.project.exists():
        p.error(f"{args.project} not found")
    dump = options.default_dump()
    program = tracks.main_program(dump)
    (blocks, reads, _), _ = tracks.cached_runs(dump)
    listing = listing_of(args.project.resolve())
    ranges = classify(program.parts, listing, reads, tracks.ran_blocks(blocks), tracks.images(program.parts))
    print(render(ranges))
    if args.ranges:
        args.ranges.write_text("".join(f"{a:#010x}\t{b - a}\t{segment}\t{kind}\n" for a, b, segment, kind in ranges))


if __name__ == "__main__":
    main()
