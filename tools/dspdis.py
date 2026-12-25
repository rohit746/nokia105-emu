#!/usr/bin/env python3
"""Disassembles the program of the DSP: follows its code from the vectors, and measures which
variant of the Teak family it is written for (docs/DSP-CODE.md).

usage: .venv/bin/python -I tools/dspdis.py measure [IMAGE.bin]          the counts of docs/DSP-CODE.md
       .venv/bin/python -I tools/dspdis.py check [IMAGE.bin]            that they still hold (make dspcode)
       .venv/bin/python -I tools/dspdis.py list OUT.txt [IMAGE.bin]     a listing
       .venv/bin/python -I tools/dspdis.py targets OUT.csv [IMAGE.bin]  every jump, call and block

Without an image it takes the programs from the dump's flash. A listing is firmware: keep it out
of git. measure prints counts and addresses only.
"""
import argparse
import collections
import csv
import random
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import teak  # noqa: E402

# reset, trap, not maskable, and the three interrupts: where the family starts
VECTORS = (0x0000, 0x0002, 0x0004, 0x0006, 0x000e, 0x0016)
TABLES = range(0x20, 0x14f)     # tables right behind the first call, which doesn't return
SEED, ROUNDS = 47, 20       # of the controls
DOCUMENT = ROOT / "docs" / "DSP-CODE.md"


def words_of(data):
    return [int.from_bytes(data[at:at + 2], "little") for at in range(0, len(data) - 1, 2)]


class Code:
    """What a program runs from some places on: instructions, and how it got there.

    Behind a call it goes on only once something in the function called returns; a function outside
    the image is taken to. "push ADDRESS" right before a jump makes that a call that returns there.
    """

    def __init__(self, words, starts, variant):
        self.words, self.variant = words, variant
        self.found = {}         # place -> Instruction
        self.sources = collections.defaultdict(set)     # place -> {(from where, "jump", "call", "return" or "start")}
        self.invalid = set()    # places that are reached and hold no instruction
        self.ends = set()       # places where a path runs out of the image
        self.outside = collections.defaultdict(set)     # place outside the image -> {(from where, how)}
        self.computed = set()   # jumps and calls whose target a register holds
        self.pushed = set()     # jumps behind a push of the address to return to
        self.blocks = {}        # block repeat -> the last word it repeats
        self.behind = set()     # the first word behind a jump or a return without a condition
        self.returning = set()  # places from where a path leads to a return
        self.before = collections.defaultdict(set)      # place -> the places that go on there
        self.waiting = collections.defaultdict(set)     # function -> {(call of it, place behind the call)}
        self.filled = 0         # places that fill() went on from
        self.follow(starts)

    def follow(self, starts):
        self.todo = []
        for at in starts:
            self.go(at, None, "start")
        while self.todo:
            self.path(self.todo.pop())

    def go(self, at, source, how):
        """Has the path from a place on followed."""
        if not 0 <= at < len(self.words):
            self.outside[at].add((source, how))
            return
        self.sources[at].add((source, how))
        if how != "call" and source is not None:
            self.link(source, at)
        self.todo.append(at)

    def link(self, source, at):
        """The function that has the place source goes on at another."""
        self.before[at].add(source)
        if at in self.returning:
            self.returns(source)

    def call(self, at, source, behind):
        """A call of the place at (None where a register holds it) that returns to the place behind."""
        if at is not None:
            self.go(at, source, "call")
        if at is None or at in self.returning or not 0 <= at < len(self.words):
            self.go(behind, source, "return")
        else:
            self.waiting[at].add((source, behind))

    def returns(self, at):
        """A path leads from this place to a return, and so from all before it."""
        todo = [at]
        while todo:
            at = todo.pop()
            if at in self.returning:
                continue
            self.returning.add(at)
            todo += self.before[at]
            for source, behind in self.waiting.pop(at, ()):
                self.go(behind, source, "return")

    def path(self, at):
        before = None
        while at not in self.found:
            if at >= len(self.words):
                self.ends.add(at)
                return
            ins = teak.decode(self.words, at, self.variant)
            if ins is None:
                (self.ends if at == len(self.words) - 1 else self.invalid).add(at)
                return
            self.found[at] = ins
            if before is not None:
                self.link(before.at, at)
            behind, flow, target = at + ins.length, ins.flow, ins.target
            if flow in ("jump", "call") and target is None:
                self.computed.add(at)
            if flow == "jump" and before is not None and before.name == "push" and before.row.second:
                self.pushed.add(at)
                self.call(target, at, before.values["w"])
            elif flow == "call":
                self.call(target, at, behind)
                return
            elif flow == "jump" and target is not None:
                self.go(target, at, flow)
            elif flow == "block":
                self.blocks[at] = target
            elif flow == "return":
                self.returns(at)
            elif flow == "return+2":
                self.delayed(behind)
                self.returns(at)
                return
            if flow in ("jump", "return") and not ins.conditional:
                self.behind.add(behind)
                return
            before, at = ins, behind
        if before is not None:
            self.link(before.at, at)

    def delayed(self, at):
        """The two words behind a delayed return, which still run."""
        end = at + 2
        while at < end:
            ins = teak.decode(self.words, at, self.variant) if at < len(self.words) else None
            if ins is None:
                self.invalid.add(at)
                return
            self.found[at] = ins
            at += ins.length
        self.behind.add(at)

    def fill(self):
        """Goes on from the first word that isn't 0 behind each jump and return, which is where the
        next function starts, until nothing is new."""
        tried = set()
        while True:
            covered, new = self.covered, None
            for at in sorted(self.behind):
                while at < len(self.words) and self.words[at] == 0:
                    at += 1
                if at < len(self.words) and at not in covered and at not in tried:
                    new = at
                    break
            if new is None:
                return
            tried.add(new)
            self.filled += 1
            self.follow([new])

    @property
    def covered(self):
        """The words of all instructions."""
        return {at + i for at, ins in self.found.items() for i in range(ins.length)}

    @property
    def overlaps(self):
        """Instructions that start in the second word of another."""
        return {at + 1 for at, ins in self.found.items() if ins.length == 2 and at + 1 in self.found}

    @property
    def cut_blocks(self):
        """Blocks whose last word isn't the last one of an instruction."""
        last = {at + ins.length - 1 for at, ins in self.found.items()}
        return {at for at, end in self.blocks.items() if end not in last}

    def sets(self):
        return collections.Counter(ins.row.set for ins in self.found.values())


def sweep(words, variant):
    """Instructions and words that are none, one after another from the first word to the last."""
    at = good = bad = 0
    while at < len(words):
        ins = teak.decode(words, at, variant)
        good, bad = good + bool(ins), bad + (not ins)
        at += ins.length if ins else 1
    return good, bad


def swapped(words):
    return [word >> 8 | (word & 0xff) << 8 for word in words]


def shuffled(words, seed):
    """The same words in another order."""
    out = list(words)
    random.Random(seed).shuffle(out)
    return out


def program(image):
    """The words of the program, without the tables behind it: from a file, or from the dump's flash."""
    import dspimage
    if image:
        return words_of(dspimage.Program.decode(image.read_bytes()).code)
    import flashimage
    import options
    kernel = flashimage.Image.decode((options.default_dump() / "flash.bin").read_bytes()).kernel
    found = dspimage.Image.decode(flashimage.unpack_stream(kernel[flashimage.DSP_STREAM:], 0))
    codes = {program.code for program in found.programs.values() if program}
    if len(codes) != 1:
        raise SystemExit(f"the flash has {len(codes)} different programs: give one as a file")
    return words_of(codes.pop())


def labels(code):
    """{place: name} for what is jumped to or called."""
    names = {at: f"vector_{at:02x}" for at in VECTORS if at in code.found}
    for at, sources in code.sources.items():
        hows = {how for _, how in sources}
        names.setdefault(at, f"sub_{at:04x}" if "call" in hows else f"loc_{at:04x}")
    return names


def listing(code):
    """The lines of a listing: the code that is reached, and all other words as data."""
    names, covered, at = labels(code), code.covered, 0
    while at < len(code.words):
        if at in names:
            come = sorted({f"{source:04x}" for source, _ in code.sources[at] if source is not None})
            yield f"\n{names[at]}:" + (f"    ; from {' '.join(come)}" if come else "")
        ins = code.found.get(at)
        if ins:
            raw = " ".join(f"{word:04x}" for word in code.words[at:at + ins.length])
            text = ins.text
            if ins.target in names:
                text = re.sub(rf"{ins.target:#06x}", names[ins.target], text)
            elif ins.target is not None:
                text += "    ; outside the image"
            yield f"{at:04x}  {raw:9}  {text}"
            # an instruction inside this one gets a line of its own
            at += 1 if at + 1 in code.found else ins.length
            continue
        end = at + 1
        while end < len(code.words) and end not in covered and end not in names and end % 8:
            end += 1
        yield f"{at:04x}  .word {' '.join(f'{word:04x}' for word in code.words[at:end])}"
        at = end


def targets(code):
    """A row for each jump, call and block with a target, and each whose target a register holds."""
    for at in sorted(code.found):
        ins = code.found[at]
        if ins.target is not None:
            yield {"at": f"{at:#06x}", "how": ins.flow, "target": f"{ins.target:#06x}",
                   "inside": "yes" if ins.target < len(code.words) else "no"}
        elif at in code.computed:
            yield {"at": f"{at:#06x}", "how": ins.flow, "target": "", "inside": ""}


def frames(code):
    """How far above r7 functions read that begin with push r7 and mov sp, r7: what their caller
    left on the stack. {distance: instructions}"""
    out, starts = collections.Counter(), sorted(set(code.sources) | code.behind)
    for at in sorted(code.found):
        if code.found[at].text != "push r7" or getattr(code.found.get(at + 1), "text", "") != "mov sp, r7":
            continue
        end = next((start for start in starts if start > at and start - 1 not in code.found), len(code.words))
        while at < end and at in code.found:
            ins = code.found[at]
            for distance in re.findall(r"\[r7\+(\d+)\]", ins.text):
                out[int(distance)] += 1
            if ins.flow == "return" and not ins.conditional:
                break
            at += ins.length
    return out


def row(name, *values):
    return "| " + " | ".join([name, *(f"{value:,}" if isinstance(value, int) else value for value in values)]) + " |"


def head(*names):
    return ["", "| | " + " | ".join(names) + " |", "|---|" + "---:|" * len(names)]


def spread(values):
    values = sorted(values)
    return f"{sum(values) / len(values):,.0f} ({values[0]:,} to {values[-1]:,})"


def facts(words, code):
    """The lines of docs/DSP-CODE.md on the program as it is; code is all of it, as TeakLite."""
    variants = list(teak.VARIANTS)
    yield from head("instructions", "words", "no instruction", "inside another", *teak.SETS)
    for variant in variants:
        run = Code(words, VECTORS, variant)
        for name in ("from the vectors", "and behind each end"):
            if name.startswith("and"):
                run.fill()
            sets = run.sets()
            yield row(f"`{variant}`, {name}", len(run.found), len(run.covered), len(run.invalid), len(run.overlaps),
                      *(sets[name] for name in teak.SETS))
    inside = [(at, how) for at, sources in code.sources.items() for source, how in sources if source is not None]
    hows = collections.Counter(how for _, how in inside)
    covered, rows = code.covered, {id(ins.row) for ins in code.found.values()}
    left = [at for at, word in enumerate(words) if word and at not in covered]
    above = frames(code)
    yield from head("count")
    yield row("words of the program", len(words))
    yield row("of them 0 and not reached", sum(word == 0 and at not in covered for at, word in enumerate(words)))
    yield row("others that aren't reached", len(left))
    yield row(f"of these from {TABLES.start:#x} to {TABLES.stop:#x}", sum(at in TABLES for at in left))
    yield row("places that a path starts from, vectors included", len(VECTORS) + code.filled)
    yield row("rows of the instruction table in use", len(rows))
    yield row("jumps to places in the program", hows["jump"])
    yield row("calls of places in the program", hows["call"])
    yield row("functions called in the program", len({at for at, how in inside if how == "call"}))
    yield row("jumps and calls out of the program", sum(map(len, code.outside.values())))
    yield row(f"places they go to, {min(code.outside, default=0):#x} to {max(code.outside, default=0):#x}", len(code.outside))
    yield row("jumps to an address in a register", len(code.computed))
    yield row("return addresses pushed as one word before a jump", len(code.pushed))
    yield row("block repeats", len(code.blocks))
    yield row("of them with an end that is no last word of an instruction", len(code.cut_blocks))
    yield row("with an end in the second word of one", sum(end not in code.found for end in code.blocks.values()))
    yield row("reads or writes of `[r7+1]` in functions with a frame", above[1])
    yield row("of `[r7+2]`", above[2])


def controls(words, code):
    """The same counts for the same words in a wrong order."""
    variants, starts = list(teak.VARIANTS), sorted(code.sources)
    seeds = range(SEED, SEED + ROUNDS)
    kinds = (("as it is", [words]), ("bytes swapped", [swapped(words)]), ("shuffled", [shuffled(words, seed) for seed in seeds]))

    def cells(runs):
        return [counts[0] if len(counts) == 1 else spread(counts) for counts in runs]
    yield from head(*(f"`{variant}`" for variant in variants))
    yield row("first words that are no instruction, of 65,536", *(teak.lookup(variant).count(None) for variant in variants))
    yield from head(*(f"`{variant}`" for variant in variants))
    for name, orders in kinds:
        yield row(f"one after another, {name}", *cells([[sweep(order, v)[1] for order in orders] for v in variants]))
    yield from head(*(f"`{variant}`: {what}" for variant in variants for what in ("instructions", "paths that fail")), "`teak`: not in TeakLite")
    for name, orders in kinds:
        counts = []
        for variant in variants:
            runs = [Code(order, starts, variant) for order in orders]
            counts += [[len(run.found) for run in runs], [len(run.invalid) for run in runs]]
        sets = [run.sets() for run in runs]
        yield row(f"followed from {len(starts):,} places, {name}", *cells(counts), *cells([[s["ext"] + s["dual"] for s in sets]]))


def check(words, code):
    """What docs/DSP-CODE.md says of the program has to be so."""
    wrong = []
    for what, places in (("reach no instruction", code.invalid), ("lie inside another instruction", code.overlaps),
                         ("are block repeats that end inside an instruction", code.cut_blocks)):
        if places:
            wrong.append(f"{len(places)} places {what}, first {min(places):#x}")
    text = DOCUMENT.read_text()
    wrong += [f"{DOCUMENT.name} hasn't got the line {line}" for line in facts(words, code) if line and line not in text]
    if wrong:
        raise SystemExit("\n".join(wrong))
    print(f"{len(code.found):,} instructions of the DSP's program, all of them TeakLite's, as {DOCUMENT.name} says")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = p.add_subparsers(dest="command", required=True)
    for name in ("measure", "check", "list", "targets"):
        command = commands.add_parser(name)
        if name in ("list", "targets"):
            command.add_argument("out", type=Path)
        command.add_argument("image", type=Path, nargs="?")
    args = p.parse_args()
    words = program(args.image)
    code = Code(words, VECTORS, "tl")
    code.fill()
    if args.command == "check":
        check(words, code)
    elif args.command == "measure":
        for line in (*facts(words, code), *controls(words, code)):
            print(line)
    else:
        with open(args.out, "w", newline="") as out:
            if args.command == "list":
                out.writelines(line + "\n" for line in listing(code))
            else:
                rows = csv.DictWriter(out, ["at", "how", "target", "inside"], lineterminator="\n")
                rows.writeheader()
                rows.writerows(targets(code))
        print(f"{args.out}: {len(code.found):,} instructions, {len(code.covered):,} of {len(words):,} words")


if __name__ == "__main__":
    main()
