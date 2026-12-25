"""The instructions of the Teak family, as tables: docs/teak-instructions.csv and, for the kinds
of operands in it, docs/teak-operands.csv. docs/DSP-CODE.md says where they are from.

    ins = decode(words, at, "tl")       # None where the variant has no such instruction
    ins.length, ins.text, ins.flow, ins.target

A row has a pattern of 16 bits: 0 and 1, a letter for each bit of a field, and - for a bit that
doesn't count. Its second word, if it has one, is the field w. {far} in the operands is the
address of h and w together. The column set says which variant has the instruction (VARIANTS),
except which values of a field belong to another one, and flow where it goes on (FLOWS).
"""
import csv
import functools
import re
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
INSTRUCTIONS = ROOT / "docs" / "teak-instructions.csv"
OPERANDS = ROOT / "docs" / "teak-operands.csv"
FIELDS = ["set", "pattern", "second", "fields", "except", "name", "operands", "flow"]
KIND_FIELDS = ["kind", "bits", "values", "extended", "what"]

SETS = {"tl": "every variant has it",
        "old": "a move or test of a0 or a1, whose place TeakLite II and Teak give to another one",
        "ext": "TeakLite II or Teak, with one multiplier",
        "dual": "needs the second multiplier: its factors x1 and y1, its product p1 or its shifter"}
# what each variant has, and whether it has the values that a kind marks as extended
VARIANTS = {"tl": (("tl", "old"), False),
            "tl2": (("tl", "ext"), True),
            "teak": (("tl", "ext", "dual"), True)}
FLOWS = {"": "with the next instruction",
         "jump": "at its target; also with the next one if it has a condition",
         "call": "at its target and, after that returns, with the next one",
         "return": "where the stack says; also with the next one if it has a condition",
         "return+2": "the same, after the two words behind it",
         "block": "with the next one; the words up to its target are repeated",
         "trap": "at the vector 2",
         "pc=": "with the next one, unless the field named is pc: then that is a jump"}


class FormatError(ValueError):
    """A table that can't be right."""


class Kind(NamedTuple):
    name: str
    bits: int
    values: tuple       # what each number means; None for one that isn't allowed
    how: str            # "names", "flags" (a name for each bit), "number" or "signed"
    extended: frozenset     # the numbers that TeakLite doesn't have

    def show(self, value):
        if self.how == "names":
            return self.values[value]
        if self.how == "flags":
            return " ".join(name for bit, name in enumerate(self.values) if value >> bit & 1)
        return f"{self.signed(value):+d}" if self.how == "signed" else f"{value:#x}"

    def signed(self, value):
        return value - (1 << self.bits) if self.how == "signed" and value >> self.bits - 1 else value


class Row(NamedTuple):
    set: str
    mask: int
    base: int
    unused: int
    second: str         # the kind of the second word, or ""
    fields: dict        # letter -> (kind, lowest bit)
    excluded: dict      # letter -> values
    name: str
    operands: str
    flow: str


class Instruction(NamedTuple):
    at: int
    row: Row
    values: dict        # letter -> number, w for the second word
    length: int

    def shown(self, letter):
        kind = self.row.second if letter == "w" else self.row.fields[letter][0]
        return kinds()[kind].show(self.values[letter])

    @property
    def conditional(self):
        return self.row.fields.get("c", ("",))[0] == "cond" and self.values["c"] != 0

    @property
    def flow(self):
        """One of FLOWS, with "pc=" resolved to a jump or nothing."""
        if self.row.flow.startswith("pc="):
            return "jump" if self.shown(self.row.flow[3:]) == "pc" else ""
        return self.row.flow

    @property
    def target(self):
        """The address that the instruction itself names for a jump, a call or a block's last word."""
        if self.flow not in ("jump", "call", "block") or self.row.second not in ("", "code16", "imm16"):
            return None
        if self.row.fields.get("d", ("",))[0] == "code_near":
            return self.at + 1 + kinds()["code_near"].signed(self.values["d"])
        return self.values.get("h", 0) << 16 | self.values["w"] if "w" in self.values else None

    @property
    def name(self):
        return self.row.name.format_map({letter: self.shown(letter) for letter in self.row.fields})

    @property
    def operands(self):
        given = {letter: self.shown(letter) for letter in self.values}
        if self.row.fields.get("c", ("",))[0] == "cond":
            given["c"] = f", {given['c']}" if given["c"] != "always" else ""
        if self.target is not None:
            given.update(far=f"{self.target:#06x}", d=f"{self.target:#06x}")
        return re.sub(r"^, ", "", self.row.operands.format_map(given))

    @property
    def text(self):
        return f"{self.name} {self.operands}".rstrip()


def read(path, fields):
    with open(path, newline="") as file:
        rows = csv.DictReader(file)
        if rows.fieldnames != fields:
            raise FormatError(f"{path.name}: its columns are {rows.fieldnames}")
        return list(rows)


def numbers(text, bits):
    """The numbers of "6 7" or "16+"."""
    if text.endswith("+"):
        return frozenset(range(int(text[:-1]), 1 << bits))
    return frozenset(map(int, text.split()))


@functools.cache
def kinds():
    out = {}
    for row in read(OPERANDS, KIND_FIELDS):
        bits, text = int(row["bits"]), row["values"]
        how, _, names = text.partition(":") if text.startswith("flags:") else ("names", "", text)
        values = tuple(None if v == "?" else v for v in (names.split("|") if "|" in names else names.split()))
        if text in ("number", "signed"):
            how, values = text, ()
        elif len(values) != (bits if how == "flags" else 1 << bits):
            raise FormatError(f"{row['kind']}: {len(values)} values for {bits} bits")
        if row["kind"] in out:
            raise FormatError(f"{row['kind']} is there twice")
        out[row["kind"]] = Kind(row["kind"], bits, values, how, numbers(row["extended"], bits))
    return out


def parse(row):
    """A Row of a line of the table."""
    pattern = row["pattern"].replace(" ", "")
    if len(pattern) != 16 or row["set"] not in SETS:
        raise FormatError(f"{row}")
    named, fields, excluded = dict(f.split(":") for f in row["fields"].split()), {}, {}
    for letter in sorted(set(pattern) - set("01-")):
        run = re.search(f"{letter}+", pattern)
        kind = kinds()[named[letter]]
        if pattern.count(letter) != len(run[0]) or len(run[0]) != kind.bits:
            raise FormatError(f"{pattern}: the field {letter} isn't {kind.bits} bits in one piece")
        fields[letter] = (kind.name, 16 - run.end())
    if fields.keys() != named.keys():
        raise FormatError(f"{pattern}: its fields are {row['fields']}")
    if row["except"]:
        letter, _, values = row["except"].partition("=")
        excluded[letter] = {kinds()[named[letter]].values.index(v) for v in values.split()}
    if row["second"] and kinds()[row["second"]].bits != 16:
        raise FormatError(f"{pattern}: the second word is {row['second']}")
    known = {*fields, "far"} if row["second"] else {*fields}
    if set(re.findall(r"{(\w+)}", row["name"] + row["operands"])) - known - ({"w"} if row["second"] else set()):
        raise FormatError(f"{pattern}: {row['operands']} names a field that isn't there")
    if row["flow"] not in FLOWS and not (row["flow"][:3] == "pc=" and row["flow"][3:] in fields):
        raise FormatError(f"{pattern}: the flow {row['flow']}")
    return Row(row["set"], int(re.sub("[^01]", "0", re.sub("[01]", "1", re.sub("[^01]", "x", pattern))), 2),
               int(re.sub("[^01]", "0", pattern), 2), int(re.sub("[^-]", "0", pattern).replace("-", "1"), 2),
               row["second"], fields, excluded, row["name"], row["operands"], row["flow"])


@functools.cache
def rows():
    return [parse(row) for row in read(INSTRUCTIONS, FIELDS)]


def words_of(row, extended=True):
    """Each first word that a row stands for."""
    free = 0xffff & ~row.mask
    bits, word = [bit for bit in range(16) if free >> bit & 1], 0
    for number in range(1 << len(bits)):
        word = row.base | sum(1 << bit for i, bit in enumerate(bits) if number >> i & 1)
        for letter, (name, low) in row.fields.items():
            kind = kinds()[name]
            value = word >> low & (1 << kind.bits) - 1
            if (kind.how == "names" and kind.values[value] is None or value in row.excluded.get(letter, ())
                    or not extended and value in kind.extended):
                break
        else:
            yield word


@functools.cache
def lookup(variant):
    """The row of each of the 65,536 first words, or None."""
    sets, extended = VARIANTS[variant]
    found = [None] * 0x10000
    for row in rows():
        if row.set in sets:
            for word in words_of(row, extended):
                if found[word]:
                    raise FormatError(f"{word:#06x} is both {found[word].name} and {row.name} in {variant}")
                found[word] = row
    return found


def decode(words, at, variant="teak"):
    """The instruction at a place, or None. A second word that lies behind the end counts as none."""
    row = lookup(variant)[words[at]]
    if row is None or row.second and at + 1 >= len(words):
        return None
    values = {letter: words[at] >> low & (1 << kinds()[name].bits) - 1 for letter, (name, low) in row.fields.items()}
    if row.second:
        values["w"] = words[at + 1]
    return Instruction(at, row, values, 2 if row.second else 1)
