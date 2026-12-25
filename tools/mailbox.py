#!/usr/bin/env python3
"""Checks what docs/DSP.md says of the memory shared with the DSP against the
firmware's code.

usage: .venv/bin/python -I tools/mailbox.py check     (make mailbox) what the two files lack or have too much
       .venv/bin/python -I tools/mailbox.py counts    how many accesses there are, and how many have a row
       .venv/bin/python -I tools/mailbox.py list      each access, with its row
       .venv/bin/python -I tools/mailbox.py sample    a random tenth of the catalogue, to derive again

docs/dsp-memory.csv has the layout, a row for each field, and docs/dsp-messages.csv
the catalogue, a row for each command, message, frame, block, table and word that
the ARM and the DSP exchange. tools/dspaccess.py finds the accesses in the code.
check wants, of the dump's firmware:

- a field for every place that an instruction reads or writes, with the function
  among those that write or read it there, and no function there that doesn't;
- a row of the catalogue for every command that a function sends, for every number
  that the handler of the DSP's messages knows (0x0404a8a8), for every table
  (0x0402edec), for every function that queues a frame, sends a block or takes one,
  and no row for anything else;
- that every field leads to a row of the catalogue.
"""
import argparse
import collections
import csv
import random
import sys
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import driver_ids  # noqa: E402
import dspaccess  # noqa: E402
import ledger  # noqa: E402
import options  # noqa: E402
import segments  # noqa: E402

MEMORY, MESSAGES = ROOT / "docs" / "dsp-memory.csv", ROOT / "docs" / "dsp-messages.csv"
SEND, QUEUE, BLOCK_OUT, BLOCK_IN = 0x0402dfee, 0x0402dd52, 0x0402dece, 0x0402e0da
HANDLER, HANDLER_SWITCH, UNKNOWN_CASE = 0x0404a8a8, 0x0404aa2e, 0x0404abec     # the case that stops the phone
FRAMES_WANTED = 4           # the message that 0x0404a8a8 takes before its switch
TABLE, TABLE_SWITCH = 0x0402edec, 0x0402ee14
COPY = {0x0001ac58: 2, 0x0001ac96: 2, 0x0400b374: 2, 0x00024b1c: 2, 0x00024ac0: 2}     # function -> the argument with the size
ONE = {0x0402f568: "W", 0x0402f57e: "R"}   # they write or read a halfword again until it is right
# these hand on numbers that look like a pointer into the memory: bits for the streams of a sound
FLAGS = {0x0403eb54, 0x0403ebd4}
KINDS = "boot", "command", "message", "frame", "block_out", "block_in", "table", "fiq", "value", "dump"
SEEN = "observed", "played", "inferred"


class Field(NamedTuple):
    place: int          # from the start of the shared memory, or of the window
    size: int           # bytes
    entries: int        # of a ring or a list, else 1
    step: int           # from one entry to the next
    name: str
    what: str
    by: str             # who writes it: ARM, DSP or both
    writes: tuple       # the functions that write it
    reads: tuple        # and those that read it
    rows: tuple         # of the catalogue: "kind" or "kind number"
    seen: str

    @property
    def base(self):
        return dspaccess.WINDOW[0] if self.name.startswith("window_") else dspaccess.SHARED[0]

    def covers(self, address, loose):
        """Whether an access there can be one of the field: at a place that is
        known, or at that of an entry of a ring, which is that of the first."""
        off = address - self.base - self.place
        if 0 <= off < self.size:
            return True
        return not loose and self.entries > 1 and 0 <= off < self.entries * self.step and off % self.step < self.size


class Message(NamedTuple):
    kind: str
    number: str         # in hexadecimal; a word for what has none
    name: str
    way: str            # ARM > DSP or DSP > ARM
    carries: str
    code: tuple         # who sends it, or who takes it
    needs: str          # what the firmware needs to go on
    emulator: str       # what dsp.py does
    seen: str
    evidence: str

    @property
    def key(self):
        return self.kind, self.number


def addresses(text):
    return tuple(int(word, 16) for word in text.split())


def load_memory(path=MEMORY):
    with open(path, newline="", encoding="utf-8") as file:
        return [Field(int(r["place"].lstrip("+"), 16), int(r["size"], 0), int(r["entries"]), int(r["step"], 0), r["name"],
                      r["what"], r["written_by"], addresses(r["arm_writes"]), addresses(r["arm_reads"]),
                      tuple(filter(None, r["rows"].split("; "))), r["seen"]) for r in csv.DictReader(file)]


def load_messages(path=MESSAGES):
    with open(path, newline="", encoding="utf-8") as file:
        return [Message(*(addresses(r[k]) if k == "code" else r[k] for k in Message._fields)) for r in csv.DictReader(file)]


class Use(NamedTuple):
    """An instruction of a function that touches the memory, or that has
    another function do so with a pointer of its own."""
    at: int
    function: int
    how: str            # "R" or "W"
    place: int
    loose: bool
    size: int           # bytes; 0 if it isn't known


def uses(finder, found):
    """The Uses among the accesses. Those of a function that got the pointer
    from its caller are the caller's: a copy, for one."""
    def ways(access, seen=frozenset()):
        """Whether what a call hands over is read, written or both there."""
        target, n, _ = access.value
        for given in finder.contexts[target]:
            if (target, given, n) in seen or (n, (access.place, access.loose)) not in given:
                continue
            for a in finder.runs[target, given].found.values():
                if a.via >> n & 1:
                    yield from ways(a, seen | {(target, given, n)}) if a.how == "call" else a.how
    out = set()
    for a in found:
        if a.via:
            continue
        functions = finder.holders(a.at)
        if a.how != "call":
            out |= {Use(a.at, f, a.how, a.place, a.loose, a.size) for f in functions}
            continue
        target, _, arguments = a.value
        if target & ~1 in ONE:
            out |= {Use(a.at, f, ONE[target & ~1], a.place, a.loose, 2) for f in functions}
            continue
        n = COPY.get(target & ~1)
        size = arguments[n][0] if n is not None and not arguments[n][1] else 0
        if a.at in dspaccess.KEPT_CALLS or n is None:
            size = 0
        out |= {Use(a.at, f, how, a.place, a.loose, size) for f in functions for how in set(ways(a))}
    return sorted(out)


def places(use):
    """What a use touches, by halfwords; only its start if no size is known."""
    return range(use.place, use.place + (use.size or 1), 2)


def fields_of(use, memory):
    """The fields that have a part of what a use touches, with its function."""
    return [f for f in memory if use.function in (f.writes if use.how == "W" else f.reads)
            and any(f.covers(place, use.loose) for place in places(use))]


def uncovered(use, memory):
    """Whether a part of what a use touches has no field."""
    mine = fields_of(use, memory)
    return any(not any(f.covers(place, use.loose) for f in mine) for place in places(use))


class Firmware:
    """What the code has, for the catalogue."""

    def __init__(self, parts, rows):
        finder = self.finder = dspaccess.Finder(parts, rows, [
            int(m.address, 16) for m in ledger.load_noreturn(rows) if ":" not in m.address])
        for function in (SEND, BLOCK_OUT):
            finder.want(finder.calls[function])
        self.uses = uses(finder, finder.find())
        self.helped = {a.at for run in finder.runs.values() for a in run.found.values() if a.via and a.how != "call"}
        self.commands, self.blocks_out = collections.defaultdict(set), collections.defaultdict(set)
        for (at, target), calls in finder.called.items():
            function = finder.owner(at | 1)[0]
            for arguments, word in calls:
                if target == SEND | 1:
                    self.commands["any" if not word or word[1] else f"{word[0] & 0xffff:02x}"].add(function)
                elif target == BLOCK_OUT | 1:
                    self.blocks_out[f"{arguments[1][0]:x}"].add(function)
        code = finder.code
        self.messages = {f"{n:02x}" for n, case in enumerate(self.cases(code, HANDLER_SWITCH)[:-1])
                         if case != UNKNOWN_CASE} | {f"{FRAMES_WANTED:02x}"}
        self.tables = {f"{n:02x}" for n in range(len(self.cases(code, TABLE_SWITCH)) - 1)}
        self.queue, self.blocks_in = self.callers(QUEUE), self.callers(BLOCK_IN)
        self.unknown = {finder.owner(at | 1)[0] for at in finder.unknown()} - FLAGS

    @staticmethod
    def cases(code, table):
        """Where the cases of a switch go, and last where any other number does."""
        return [table + 2 * n for n in code.read(table + 1, code.number(table, 1) + 1)]

    def callers(self, function):
        return {self.finder.owner(at)[0] for at in self.finder.calls[function]}


def listed(messages, kind):
    return {m.number: set(m.code) for m in messages if m.kind == kind}


def problems(firmware, memory, messages):
    """What is wrong with the two files."""
    keys = {m.key for m in messages} | {m.kind for m in messages}
    used = collections.defaultdict(set)
    for use in firmware.uses:
        mine = fields_of(use, memory)
        if uncovered(use, memory):
            yield (f"0x{use.at:08x} in 0x{use.function:08x} {'writes' if use.how == 'W' else 'reads'} 0x{use.place:08x}"
                   f"{' and on' if use.loose or use.size > 4 else ''}: no field has it")
        for f in mine:
            used[f.name, use.how].add(use.function)
    for f in memory:
        for how, functions in (("W", f.writes), ("R", f.reads)):
            for function in functions:
                if function not in used[f.name, how]:
                    yield f"{f.name}: 0x{function:08x} doesn't {'write' if how == 'W' else 'read'} it"
        for row in f.rows:
            if (tuple(row.split(" ", 1)) if " " in row else row) not in keys:
                yield f"{f.name}: the catalogue has no {row}"
    for kind, numbers, what in (("command", firmware.commands, "sends"), ("block_out", firmware.blocks_out, "sends")):
        rows = listed(messages, kind)
        for number in sorted(rows.keys() | numbers.keys()):
            for function in sorted(numbers.get(number, set()) - rows.get(number, set())):
                yield f"{kind} {number}: 0x{function:08x} {what} it, which the catalogue doesn't say"
            for function in sorted(rows.get(number, set()) - numbers.get(number, set())):
                yield f"{kind} {number}: 0x{function:08x} doesn't send it"
    for kind, numbers in (("message", firmware.messages), ("table", firmware.tables)):
        rows = listed(messages, kind).keys()
        yield from (f"{kind} {number}: no row in the catalogue" for number in sorted(numbers - rows))
        yield from (f"{kind} {number}: the firmware doesn't know it" for number in sorted(rows - numbers))
    for kind, functions in (("frame", firmware.queue), ("block_in", firmware.blocks_in)):
        rows = set().union(*listed(messages, kind).values())
        yield from (f"{kind}: 0x{function:08x} is in no row" for function in sorted(functions - rows))
    for function in sorted(firmware.unknown):
        yield f"0x{function:08x} hands a pointer to a function that nobody knows"


def file_problems(memory, messages, known):
    """What is wrong with the two files whatever the firmware is. known: the
    addresses that the ledger has."""
    for name, rows, order in (("dsp-memory.csv", [f.name for f in memory], [(f.base, f.place) for f in memory]),
                              ("dsp-messages.csv", [m.key for m in messages],
                               [(KINDS.index(m.kind) if m.kind in KINDS else 99, m.number) for m in messages])):
        yield from (f"{name}: {key} is there twice" for key, n in collections.Counter(rows).items() if n > 1)
        if order != sorted(order):
            yield f"{name} isn't sorted"
    reached = {word for f in memory for word in f.rows}
    for f in memory:
        if f.seen not in SEEN or f.by not in ("ARM", "DSP", "both") or f.step < f.size and f.entries > 1 or not f.rows:
            yield f"{f.name}: a column is wrong"
        if (f.by == "DSP" and f.writes and not f.reads) or (f.by == "ARM" and not f.writes):
            yield f"{f.name}: who writes it doesn't fit the functions"
        yield from (f"{f.name}: 0x{a:08x} isn't in the ledger" for a in f.writes + f.reads if a not in known)
    for m in messages:
        if m.kind not in KINDS or m.way not in ("ARM > DSP", "DSP > ARM") or m.seen not in SEEN or not m.needs or not m.emulator:
            yield f"{m.kind} {m.number}: a column is wrong"
        if m.kind not in reached and f"{m.kind} {m.number}" not in reached:
            yield f"{m.kind} {m.number}: no field leads to it"
        yield from (f"{m.kind} {m.number}: 0x{a:08x} isn't in the ledger" for a in m.code if a not in known)


def known_addresses(rows):
    return {int(r.address.rpartition(":")[2], 16) for r in rows}


def counts(firmware, memory, messages):
    """The numbers of docs/DSP.md, as its table."""
    def of(first, end):
        mine = [u for u in firmware.uses if first <= u.place < end]
        return len(mine), sum(not uncovered(u, memory) for u in mine)
    lines = ["| | Accesses | With a row | Without |", "|---|---:|---:|---:|"]
    for name, area in (("The shared memory", dspaccess.SHARED), ("The window into the DSP's own", dspaccess.WINDOW)):
        n, good = of(*area)
        lines.append(f"| {name} | {n} | {good} | {n - good} |")
    by = collections.Counter(m.kind for m in messages)
    return "\n".join(lines), f"{len(memory)} fields, {len(messages)} rows in the catalogue: " + ", ".join(
        f"{by[k]} {k}" for k in KINDS)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=("check", "counts", "list", "sample"))
    p.add_argument("--seed", type=int, help="for sample: the same rows again")
    args = p.parse_args()
    memory, messages, rows = load_memory(), load_messages(), ledger.load()
    if args.command == "sample":
        seed = args.seed if args.seed is not None else random.randrange(10 ** 6)
        print(f"seed {seed}")
        for m in random.Random(seed).sample(messages, -(-len(messages) // 10)):
            print(f"{m.kind} {m.number}: {m.name}; {m.carries}; {' '.join(f'0x{a:08x}' for a in m.code)}")
        return
    firmware = Firmware(segments.load(options.default_dump()), rows)
    if args.command == "counts":
        print(*counts(firmware, memory, messages), f"{len(firmware.helped)} more instructions only get the pointer from"
              " their callers", sep="\n")
    elif args.command == "list":
        for u in firmware.uses:
            names = ", ".join(f.name for f in fields_of(u, memory)) or "NO ROW"
            row = firmware.finder.rows.get(u.function)
            print(f"0x{u.at:08x} {u.how} 0x{u.place:08x}{'+' if u.loose else ' '} {u.size:4} 0x{u.function:08x}"
                  f" {row.name if row else ''}: {names}")
    else:
        found = [*file_problems(memory, messages, known_addresses(rows)), *problems(firmware, memory, messages)]
        text, _ = counts(firmware, memory, messages)
        if text not in (ROOT / "docs" / "DSP.md").read_text(encoding="utf-8"):
            found.append(f"docs/DSP.md hasn't these numbers:\n{text}")
        ledger.stop_on(found)
        print(f"{len(firmware.uses)} accesses to the memory of the DSP have a row, and {len(messages)} rows of the"
              " catalogue fit the code")


if __name__ == "__main__":
    main()
