#!/usr/bin/env python3
"""The symbol ledger: the names in symbols/, and Ghidra as a view of them.
symbols/README.md describes the format.

usage: python3 tools/ledger.py check     rows are valid, sorted and unique
       python3 tools/ledger.py fmt       sort the files after a merge
       python3 tools/ledger.py apply     ledger -> Ghidra project
       python3 tools/ledger.py export    Ghidra project -> ledger

apply and export need GHIDRA_HOME, the directory of Ghidra 12.1.4, and the
project closed. In Ghidra a module is a namespace. apply notes in the program
what it applied, so both can tell a change made in Ghidra from one made in
the ledger, and stop without changing anything when the two disagree.
"""
import argparse
import csv
import io
import re
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import headless  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SYMBOLS = ROOT / "symbols"
PROJECT = ROOT / "analysis" / "ghidra" / "nokia.gpr"
MAIN = "ps.bin"             # the Ghidra program of the addresses without a prefix
UNSORTED = "unsorted"       # names without a module yet: no namespace in Ghidra
VENEER = "veneer"           # tools/veneers.py's rows: Ghidra shows the name of where each goes instead

ADDRESS = re.compile(r"(?:([a-z][a-z0-9_]*):)?0x([0-9a-f]{8})")
MODULE = re.compile(r"[a-z][a-z0-9_]*")
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
GHIDRA_NAME = re.compile(r"(thunk_)?(EXT_)?[A-Z]+_[0-9a-f]{8}")     # FUN_04001234
KINDS = {"arm": 4, "thumb": 2, "label": 1}      # with their alignment
NORETURN = "noreturn.csv"   # no module: the functions of the ledger that don't return
BOUNDS = "bounds.csv"       # no module: tables whose bound the code near their call doesn't show
NOT_MODULES = {NORETURN: "the functions that don't return", BOUNDS: "the bounds of tables"}     # what each file is
LEVELS = "L0", "L1", "L2", "L3"


class Row(NamedTuple):
    address: str
    kind: str
    name: str
    module: str
    level: str
    evidence: str

    @property
    def program(self):
        return ADDRESS.fullmatch(self.address)[1] or MAIN

    @property
    def key(self):
        m = ADDRESS.fullmatch(self.address)
        return m[1] or "", int(m[2], 16)

    @property
    def symbol(self):
        """(module, name) as Ghidra should have it, or None."""
        return (self.module, self.name) if self.name and self.module != VENEER else None


class State(NamedTuple):
    """What Ghidra has at an address; a symbol is (module, name) or None."""
    kind: str
    now: tuple | None       # the name somebody gave it
    base: tuple | None      # what apply last put there


# the files

def row_problems(row):
    m = ADDRESS.fullmatch(row.address)
    if not m:
        yield f"address {row.address!r} is not 0x and eight lower-case digits"
    if row.kind not in KINDS:
        yield f"kind {row.kind!r} is not one of {', '.join(KINDS)}"
    elif m and int(m[2], 16) % KINDS[row.kind]:
        yield f"{row.kind} code can't start at {row.address}"
    if not MODULE.fullmatch(row.module):
        yield f"module {row.module!r} is not lower-case letters, digits and _"
    elif f"{row.module}.csv" in NOT_MODULES:
        yield f"module {row.module!r} would be the file of {NOT_MODULES[f'{row.module}.csv']}"
    if row.level not in LEVELS:
        yield f"level {row.level!r} is not one of {', '.join(LEVELS)}"
    if row.name and not NAME.fullmatch(row.name):
        yield f"name {row.name!r} is not a C identifier"
    if GHIDRA_NAME.fullmatch(row.name):
        yield f"name {row.name!r} looks like one Ghidra makes up"
    if not row.name and row.level != "L0":
        yield f"{row.level} needs a name"
    if row.module == UNSORTED and row.level != "L0":
        yield f"{row.level} needs a module"
    if row.level in ("L2", "L3") and not row.evidence.strip():
        yield f"{row.level} needs evidence"
    if not row.evidence.isprintable():
        yield "evidence must be one line of text"


def problems(rows):
    """What is wrong with rows, a list of (where, row)."""
    found, addresses, names = [], {}, {}
    for where, row in rows:
        found += [f"{where}: {p}" for p in row_problems(row)]
        for what, value, seen in ("address", row.address, addresses), ("name", row.name, names):
            if value in seen:
                found.append(f"{where}: {what} {value} is already in {seen[value]}")
            elif value:
                seen[value] = where
    return found


def render(rows):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(Row._fields)
    writer.writerows(sorted(rows, key=lambda r: r.key))
    return out.getvalue()


def records(path, text):
    """The lines of a CSV file as (line number, fields). The text is read as
    CSV, so a quoted field is read whole; a row is one line, so a line break
    in a field is an error that names the line the row starts on."""
    reader, start = csv.reader(io.StringIO(text, newline="")), 1
    try:
        for fields in reader:
            if any("\n" in f or "\r" in f for f in fields):
                raise SystemExit(f"{path.name}:{start}: a line break in a field: a row must be one line")
            yield start, fields
            start = reader.line_num + 1
    except csv.Error as e:
        raise SystemExit(f"{path.name}:{start}: {e}") from None


def read(directory):
    """The rows as a list of (where, row), and the files that aren't in
    canonical form. Only what can't be taken apart into rows is an error."""
    rows, messy = [], []
    for path in sorted(directory.glob("*.csv")):
        if path.name in NOT_MODULES:
            continue
        text = path.read_bytes().decode()
        lines = list(records(path, text))
        if not lines or tuple(lines[0][1]) != Row._fields:
            raise SystemExit(f"{path.name}:1: the first line must be {','.join(Row._fields)}")
        here = []
        for n, fields in lines[1:]:
            if len(fields) != len(Row._fields):
                raise SystemExit(f"{path.name}:{n}: {len(fields)} fields instead of {len(Row._fields)}")
            row = Row(*fields)
            if row != Row._fields:
                here.append((f"{path.name}:{n}", row))
            if row.module != path.stem and row != Row._fields:
                raise SystemExit(f"{path.name}:{n}: module {row.module!r} belongs in {row.module}.csv")
        rows += here
        if not all(ADDRESS.fullmatch(r.address) for _, r in here) or render(r for _, r in here) != text:
            messy.append(path.name)
    return rows, messy


def stop_on(found):
    if found:
        raise SystemExit("\n".join(found))


def load(directory=SYMBOLS):
    """The ledger, checked."""
    rows, messy = read(directory)
    stop_on(problems(rows) + [f"{name}: not sorted or not plain: run tools/ledger.py fmt" for name in messy])
    return [row for _, row in rows]


def save(rows, directory=SYMBOLS):
    """Write the ledger, touching only the files that change."""
    rows = list(rows)
    stop_on(problems([(f"{row.module}.csv, {row.address}", row) for row in rows]))
    texts = {module: render(r for r in rows if r.module == module) for module in {r.module for r in rows}}
    for path in directory.glob("*.csv"):
        if path.stem not in texts and path.name not in NOT_MODULES:
            path.unlink()
    for module, text in texts.items():
        path = directory / f"{module}.csv"
        if not path.exists() or path.read_bytes() != text.encode():
            path.write_bytes(text.encode())


class Mark(NamedTuple):
    """A line of noreturn.csv: a function that doesn't return."""
    address: str
    evidence: str


def load_noreturn(rows, directory=SYMBOLS):
    """The lines of noreturn.csv, checked against the ledger's rows: each is a
    function there, with evidence, once, in the order of the rows."""
    path = directory / NORETURN
    if not path.exists():
        return []
    lines = list(records(path, path.read_text()))
    if not lines or tuple(lines[0][1]) != Mark._fields:
        raise SystemExit(f"{NORETURN}:1: the first line must be {','.join(Mark._fields)}")
    kinds = {row.address: row.kind for row in rows}
    marks, found = [], []
    for n, fields in lines[1:]:
        if len(fields) != len(Mark._fields):
            raise SystemExit(f"{NORETURN}:{n}: {len(fields)} fields instead of {len(Mark._fields)}")
        mark = Mark(*fields)
        if kinds.get(mark.address) not in ("arm", "thumb"):
            found.append(f"{NORETURN}:{n}: {mark.address} is no function of the ledger")
        if not mark.evidence.strip() or not mark.evidence.isprintable():
            found.append(f"{NORETURN}:{n}: the evidence must be one line")
        marks.append(mark)
    keys = [Row(m.address, "", "", "", "", "").key for m in marks if ADDRESS.fullmatch(m.address)]
    if len(keys) != len(marks) or keys != sorted(set(keys)):
        found.append(f"{NORETURN}: not sorted by program and address, or an address twice")
    stop_on(found)
    return marks


class Bound(NamedTuple):
    """A line of bounds.csv: a computed call of the main program that reads
    its target from a table, and either how many entries, from the first,
    its index can take, or why that isn't known (a reason of
    tools/indirect.py, ROOTS)."""
    address: str
    entries: str
    reason: str
    evidence: str


def load_bounds(directory=SYMBOLS):
    """The lines of bounds.csv as call -> (entries or None, reason or None),
    each with evidence, once, in order of address. tools/indirect.py
    (measure()) checks that each reason is one it knows and is the reason
    of a table call that would else be open."""
    path = directory / BOUNDS
    if not path.exists():
        return {}
    lines = list(records(path, path.read_text()))
    if not lines or tuple(lines[0][1]) != Bound._fields:
        raise SystemExit(f"{BOUNDS}:1: the first line must be {','.join(Bound._fields)}")
    found, out, order = [], {}, []
    for n, fields in lines[1:]:
        if len(fields) != len(Bound._fields):
            raise SystemExit(f"{BOUNDS}:{n}: {len(fields)} fields instead of {len(Bound._fields)}")
        b = Bound(*fields)
        m = ADDRESS.fullmatch(b.address)
        if not m or m[1]:
            found.append(f"{BOUNDS}:{n}: {b.address!r} is no address of the main program")
            continue
        entries = re.fullmatch(r"[0-9]+", b.entries) and 0 < int(b.entries) <= 1024      # tools/indirect.py, MOST
        if bool(b.entries) == bool(b.reason) or (b.entries and not entries):
            found.append(f"{BOUNDS}:{n}: give either entries, 1 to 1024, or a reason")
        if b.reason and not MODULE.fullmatch(b.reason):
            found.append(f"{BOUNDS}:{n}: reason {b.reason!r} is no word")
        if not b.evidence.strip() or not b.evidence.isprintable():
            found.append(f"{BOUNDS}:{n}: the evidence must be one line")
        order.append(int(m[2], 16))
        out[int(m[2], 16)] = (int(b.entries) if entries else None, b.reason or None)
    if order != sorted(set(order)):
        found.append(f"{BOUNDS}: not sorted by address, or an address twice")
    stop_on(found)
    return out


def fmt(directory=SYMBOLS):
    """Sort the files and drop the lines a merge left twice."""
    rows, _ = read(directory)
    save(dict.fromkeys(row for _, row in rows), directory)


# what Ghidra should change, and what the ledger should

def show(symbol):
    return "::".join(symbol) if symbol else "no name"


def agrees(there, symbol):
    """Ghidra has symbol, or has its name and was never told its module."""
    return there.now == symbol or (symbol and not there.base and there.now == (UNSORTED, symbol[1]))


def plan_apply(rows, state, force=False):
    """(changes, problems): the symbol each address in Ghidra should get, None
    to take its name away."""
    want = {r.address: r.symbol for r in rows if r.symbol}
    changes, found = {}, []
    for address in sorted({*want, *(a for a, s in state.items() if s.base)}):
        there, symbol = state[address], want.get(address)
        if there.now == there.base == symbol:
            continue
        if there.now != there.base and not agrees(there, symbol) and not force:
            found.append(f"{address}: {show(there.now)} in Ghidra was never exported,"
                         f" the ledger has {show(symbol)}")
        changes[address] = symbol
    return changes, found


def plan_export(rows, state):
    """(rows, problems): the ledger with the changes made in Ghidra."""
    ledger, found = {r.address: r for r in rows}, []
    for address, there in sorted(state.items()):
        row = ledger.get(address)
        have = row.symbol if row else None
        if there.now == there.base or agrees(there, have):
            continue
        if have != there.base:
            found.append(f"{address}: {show(there.now)} in Ghidra, but the ledger has {show(have)}"
                         f" instead of {show(there.base)}, which was applied")
        elif not there.now:
            found.append(f"{address}: {show(have)} has lost its name in Ghidra: delete its row or apply --force")
        elif row:
            module, name = there.now
            if not have and module == UNSORTED:
                module = row.module
            ledger[address] = row._replace(module=module, name=name)
        else:
            module, name = there.now
            ledger[address] = Row(address, there.kind, name, module, "L0" if module == UNSORTED else "L1", "")
    return list(ledger.values()), found


def kind_notes(rows, state):
    return [f"note: {r.address} {r.name} is {r.kind} in the ledger, {state[r.address].kind} in Ghidra"
            for r in rows if state[r.address].kind != r.kind]


# running Ghidra

def prefix(program):
    return "" if program == MAIN else f"{program}:"


def to_ghidra(addresses, changes=None):
    """The lines tools/ghidra/Ledger.java reads."""
    return "".join("\t".join([a.rpartition(":")[2], *([] if changes is None else changes[a] or ("", ""))]) + "\n"
                   for a in addresses)


def from_ghidra(text, program):
    """The lines it writes: address, kind, module, name, module and name applied."""
    state = {}
    for line in text.splitlines():
        address, kind, *symbols = line.split("\t")
        now, base = ((m or UNSORTED, n) if n else None for m, n in (symbols[:2], symbols[2:]))
        state[prefix(program) + address] = State(kind, now, base)
    return state


def ghidra(args, lines, write=False):
    """Run Ledger.java; it looks the addresses up, and with write changes
    them first."""
    with tempfile.TemporaryDirectory() as tmp:
        asked, answer = Path(tmp) / "asked", Path(tmp) / "answer"
        asked.write_text(lines)
        headless.run(args.project, "-process", args.program, "-noanalysis",
                     "-postScript", "Ledger.java", asked, answer, "write" if write else "read",
                     answer=answer, write=write)
        return from_ghidra(answer.read_text(), args.program)


def apply(args):
    rows = [r for r in load(args.symbols) if r.program == args.program]
    state = ghidra(args, to_ghidra(r.address for r in rows))
    changes, found = plan_apply(rows, state, args.force)
    stop_on(found and [*found, "nothing applied: export first, or apply --force to lose these"])
    if changes:
        after = ghidra(args, to_ghidra(changes, changes), write=True)
        wrong = [a for a, symbol in changes.items() if not after[a].now == after[a].base == symbol]
        stop_on([f"{a}: Ghidra has {show(after[a].now)}" for a in wrong])
    print("\n".join([*kind_notes(rows, state), f"{len(changes)} names changed in Ghidra"]))


def export(args):
    ledger = load(args.symbols)
    rows = [r for r in ledger if r.program == args.program]
    state = ghidra(args, to_ghidra(r.address for r in rows))
    after, found = plan_export(rows, state)
    stop_on(found and [*found, "nothing exported"])
    changed = set(after) - set(rows)
    if changed:
        save([r for r in ledger if r.program != args.program] + after, args.symbols)
    print("\n".join([*kind_notes(rows, state), f"{len(changed)} rows changed in the ledger"]))


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("command", choices=("check", "fmt", "apply", "export"))
    p.add_argument("--symbols", type=Path, default=SYMBOLS, help="the ledger (default: symbols)")
    p.add_argument("--project", type=Path, default=PROJECT, help="the Ghidra project's .gpr")
    p.add_argument("--program", default=MAIN, help="the program in it, and the prefix of its addresses")
    p.add_argument("--force", action="store_true", help="apply over names that were not exported")
    args = p.parse_args()
    args.project = args.project.resolve()
    if args.command == "check":
        rows = load(args.symbols)
        marks = load_noreturn(rows, args.symbols)
        bounds = load_bounds(args.symbols)
        print(f"{len(rows)} rows are fine, {len(marks)} of them don't return; {len(bounds)} tables in {BOUNDS}")
    elif args.command == "fmt":
        fmt(args.symbols)
    else:
        headless.check_log()
        with headless.lock():
            {"apply": apply, "export": export}[args.command](args)


if __name__ == "__main__":
    main()
