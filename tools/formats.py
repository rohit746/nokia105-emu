#!/usr/bin/env python3
"""The list of the data formats that the firmware uses, docs/formats.csv, and
how many of them have a parser that builds the same bytes again (docs/FORMATS.md).

usage: .venv/bin/python -I tools/formats.py check [--dump DIR]
                                      whether the list holds (make formats)
       .venv/bin/python -I tools/formats.py counts
                                      the numbers by area, as docs/FORMATS.md has them

check needs every range of docs/flash-map.csv, every type and part of the
resource image, every kind of picture, every table of tools/uitables.py and every
item of docs/nv-items.csv that has something in one row of the list, the parser
and the test of each format that counts, and, of a record in the storage, that
the parser knows what at least half of its bytes are. With a dump it also looks for
every function that opens a file: each has to be in the list. It prints names,
addresses and counts, nothing of the contents.

tools/progress.py takes load() and count() from here, and its digest covers every module of
the emulator that it loads. So this file imports the parsers only where it needs them.
"""
import argparse
import collections
import csv
import importlib
import inspect
import re
import sys
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

LIST = ROOT / "docs" / "formats.csv"
AREAS = {"flash": "The flash", "program": "In the program", "resources": "The resource image", "storage": "The storage",
         "files": "Files"}
PARSED, RAW, READ, NONE, STANDARD, NO_FORMAT = "parsed", "raw", "read", "none", "standard", "no format"
STATES = {PARSED: "a parser takes it apart into fields and builds the same bytes again",
          RAW: "a parser gives the same bytes back, but most of them only as they are",
          READ: "a parser takes it apart, and nothing builds it",
          NONE: "no parser",
          STANDARD: "a known standard, not counted",
          NO_FORMAT: "code, or erased; not counted"}
COUNTED = PARSED, RAW, READ, NONE
PARTS = "image", "pack", "module", "logo", "lang", "cscs"       # of the resource image, beside its types
TYPES = "pictures", "animations", "sounds", "texts", "fonts", "others", "colours", "rectangles"
DSP = "head", "program", "patch"
ITEMS = "docs/nv-items.csv"             # in the column code: that table has the functions of an item

# the functions of the file system that open a file, and those that only hand a path on to one:
# what calls one of them and isn't one opens a file for itself
OPEN = 0x081a35d8, 0x081a366a, 0x0802bc3c, 0x0802bfb0, 0x0400eb4c, 0x08259cb6, 0x0806ee38, 0x082167be
HAND_ON = {*OPEN, 0x081a353a, 0x0802bc0c, 0x0806ee3a}


class Row(NamedTuple):
    format: str
    area: str
    leads: str      # what is in this format: see universe(), and the address of each function that opens such a file
    what: str
    code: str       # the functions that read or write it
    state: str
    parser: str     # module.name
    test: str       # module.Class.method
    open: str       # what isn't understood, or why nothing more can be known


def load(path=LIST):
    with open(path, newline="", encoding="utf-8") as file:
        head, *lines = csv.reader(file)
    if tuple(head) != Row._fields:
        raise SystemExit(f"{path.name}: the first line should be {','.join(Row._fields)}")
    return [Row(*line) for line in lines]


def count(rows):
    """(formats that count as parsed, all that are counted): the track of the progress page."""
    return sum(r.state == PARSED for r in rows), sum(r.state in COUNTED for r in rows)


def counts(rows):
    """The table of docs/FORMATS.md."""
    found = collections.Counter((r.area, r.state) for r in rows)
    lines = ["| | Formats | Parsed | Raw | Only read | No parser | Standards beside them |", "|---|---:|---:|---:|---:|---:|---:|"]
    for areas, name in [*(((area,), name) for area, name in AREAS.items()), (tuple(AREAS), "**All**")]:
        n = {state: sum(found[area, state] for area in areas) for state in STATES}
        lines.append(f"| {name} | {sum(n[s] for s in COUNTED)} | " + " | ".join(str(n[s]) for s in (*COUNTED, STANDARD)) + " |")
    return "\n".join(lines) + "\n"


# what has to be in the list

def kept_items():
    """The rows of the catalogue whose items have something: the phone has them, or a function reads or writes them."""
    import nvstore
    return {f"item:{r.first:#x}" + (f"-{r.last:#x}" if r.last != r.first else ""): r for r in nvstore.catalogue()
            if r.size or r.fixed or r.readers or r.writers}


def tables():
    """The classes of tools/uitables.py that are a table's records."""
    import uitables
    return [name for name, kind in vars(uitables).items()
            if inspect.isclass(kind) and hasattr(kind, "pack") and hasattr(kind, "__dataclass_fields__")]


def universe():
    """The leads that a dump isn't needed for. Each has to be in one row."""
    import flashmap
    import pictures
    return {*(f"flash:{r.name}" for r in flashmap.load()), *(f"resource:{name}" for name in (*PARTS, *TYPES)),
            *(f"picture:{kind.__name__}" for kind in pictures.FORMATS),
            *(f"table:{name}" for name in tables()),
            *(f"dsp:{name}" for name in DSP), *kept_items()}


def opens(dump):
    """The functions of the firmware that open a file, by the address where they start."""
    import driver_ids
    import faults
    import ledger
    import segments
    parts = segments.load(dump)

    def read(address, size):
        return next((p.data[address - p.address:][:size] for p in parts if p.address <= address < p.address + len(p.data)), b"")
    code = faults.Code(read)
    functions = driver_ids.Functions(code, ledger.load())
    return {functions.at(at)[0] for p in parts if p.name in driver_ids.CODE
            for at, _ in driver_ids.calls(code, p.data, p.address, set(OPEN))} - HAND_ON


# records of the storage

def known(layout):
    """(the bytes of fields that say what they are, all bytes)"""
    import records
    told = size = 0
    for name, (_, field) in layout.fields.items():
        times = 1
        while isinstance(field, records.Many):
            times, field = times * field.count, field.field
        if isinstance(field, records.Layout) and not name.startswith(records.UNKNOWN):
            a, b = known(field)
        else:
            b = field.size or 1     # what takes the rest of a record has no size
            a = 0 if name.startswith(records.UNKNOWN) else b
        told, size = told + times * a, size + times * b
    return told, size


def unknown_fields(layout):
    import records
    return [name for _, _, name in records.fields(layout) if name.rsplit(".", 1)[-1].startswith(records.UNKNOWN)]


def storage_problems(row, kinds):
    """Whether the state of a row whose items are records agrees with records.py."""
    if len({id(k.layout) if k else None for k in kinds}) > 1 and any(len(k.layout.fields) > 1 for k in kinds if k):
        yield "its items have different layouts"
    if None in kinds:
        if row.parser not in ("", "records.of"):        # a parser of its own, as a file has
            return
        if row.state != NONE:
            yield f"records.py has no layout for an item of it, so it is {NONE!r}, not {row.state!r}"
        return
    for kind in kinds:
        told, size = known(kind.layout)
        state = PARSED if 2 * told >= size else RAW
        if row.state != state:
            yield f"records.py knows what {told} of the {size} bytes of {kind.name} are, so it is {state!r}, not {row.state!r}"
        missing = [name for name in unknown_fields(kind.layout) if name not in row.open.split()]
        if missing and state == PARSED:
            yield f"the column open lacks {', '.join(missing)}"


# checking

def resolve(name, folder=None):
    """What a dotted name stands for: a module of this repository and what is in it. None if it isn't there."""
    module, *rest = name.split(".")
    if not any((ROOT / place / f"{module}.py").is_file() for place in ((folder,) if folder else ("", "tools"))):
        return None
    if folder and str(ROOT / folder) not in sys.path:
        sys.path.insert(0, str(ROOT / folder))
    found = importlib.import_module(module)
    for part in rest:
        found = getattr(found, part, None)
    return found if rest else None


def problems(rows, wanted=None, opened=None):
    """What is wrong with the list. wanted: the leads that have to be in it, universe()
    if not given. opened: the functions of opens(), if there is a dump."""
    import records
    wanted, names, led = universe() if wanted is None else wanted, set(), collections.Counter()
    kinds = {(k.first, k.last): k for k in records.KINDS_OF_ITEMS}
    items = kept_items()
    for row in rows:
        def wrong(what):
            return f"{row.format}: {what}"
        if not re.fullmatch(r"[a-z][a-z0-9_]*", row.format) or row.format in names:
            yield wrong("the name is taken, or not of lower case letters, digits and _")
        names.add(row.format)
        if row.area not in AREAS or row.state not in STATES:
            yield wrong(f"no area {row.area!r} or no state {row.state!r}")
            continue
        if not row.what:
            yield wrong("nothing says what it is")
        if row.state in COUNTED and not (row.code == ITEMS or re.fullmatch(r"((boot1|bootrom):)?0x[0-9a-f]{8}"
                                                                         r"( ((boot1|bootrom):)?0x[0-9a-f]{8})*", row.code)):
            yield wrong("no function that reads or writes it")
        if (row.state in (PARSED, RAW, READ)) != bool(row.parser) or (row.state == PARSED) and not row.test:
            yield wrong(f"a format that is {row.state!r} has {'no' if not row.parser else 'a'} parser, "
                        f"{'no' if not row.test else 'a'} test")
        if row.parser and resolve(row.parser) is None:
            yield wrong(f"there is no {row.parser}")
        if row.test and not callable(resolve(row.test, "tests")):
            yield wrong(f"there is no test {row.test}")
        if row.state in (RAW, READ, NONE) and not row.open:
            yield wrong("the column open doesn't say what is missing")
        leads = row.leads.split()
        led.update(leads)
        if row.state != STANDARD and not leads:
            yield wrong("nothing leads to it")
        if row.area == "storage" and row.state in COUNTED:
            found = [items[lead] for lead in leads if lead in items]
            if found:
                for problem in storage_problems(row, [kinds.get((r.first, r.last)) for r in found]):
                    yield wrong(problem)
    files = {lead for lead in led if lead.startswith("0x")}
    yield from (f"{lead} is in {n} rows" for lead, n in sorted(led.items()) if n > 1)
    yield from (f"{lead} is in no row" for lead in sorted(wanted - led.keys()))
    yield from (f"there is no {lead}" for lead in sorted(led.keys() - wanted - files))
    if opened is not None:
        there = {f"0x{address:08x}" for address in opened}
        yield from (f"{lead} opens a file and is in no row" for lead in sorted(there - files))
        yield from (f"{lead} opens no file" for lead in sorted(files - there))


def main():
    import options
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("what", choices=["check", "counts"])
    p.add_argument("--dump", type=Path, default=options.default_dump())
    args = p.parse_args()
    rows = load()
    if args.what == "counts":
        print(counts(rows), end="")
        return
    opened = opens(args.dump)
    if found := list(problems(rows, opened=opened)):
        raise SystemExit("\n".join(found))
    parsed, all_ = count(rows)
    print(f"{parsed} of {all_} formats have a parser that builds the same bytes again; every range of the flash, part of the "
          f"resource image, item and table, and the {len(opened)} functions that open a file lead to one")


if __name__ == "__main__":
    main()
