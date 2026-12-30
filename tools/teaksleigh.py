#!/usr/bin/env python3
"""Makes the SLEIGH specification of the TeakLite from the instruction table: every encoding, text and
target from docs/teak-instructions.csv and docs/teak-operands.csv, and every effect from
docs/teak-effects.csv, whose macros and registers are in tools/teaklite/teaklite.sinc.

usage: .venv/bin/python -I tools/teaksleigh.py OUT.slaspec

docs/teak-effects.csv has a row for each instruction that a TeakLite has, by its pattern: what the
effect rests on (EVIDENCE), and the effect in SLEIGH's own language. {x} is an operand, as it is written
in the instruction: {p} the word that [page:{p}] names, {a} an accumulator, {r} a register. Behind a
colon is how it is read (Maker.symbol). A few names aren't macros but are made here, because what they
do depends on the operand: load, shift, swap, bank, jump, when, round and the operations {o}.
"""
import collections
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import teak  # noqa: E402

EFFECTS = teak.ROOT / "docs" / "teak-effects.csv"
FIELDS = ["pattern", "evidence", "effect", "note"]
EVIDENCE = {"observed": "measured by teakra's author on the DSP of a 3DS, a later variant that runs the same code",
            "inferred": "from what teakra or the public list says, or from the program, without such a measurement",
            "missing": "no source says it: the instruction has a text and no effect"}
BITS = 36                   # of an accumulator
WHOLE = ("a0", "a1", "p0")  # the registers that an operation takes whole
LONG = ("or", "and", "xor", "add", "cmp", "sub")
STATUS = ("st0", "st1", "st2", "p0h")   # registers that are put together from others
HALVES = {f"{acc}{half}": acc for acc in ("a0", "a1", "b0", "b1") for half in "lh"}
# the registers that a text can name, for the operand to be one that Ghidra knows
NAMED = {"a0", "a1", "b0", "b1", "x0", "y0", "sv", "mixp", "repc", "dvm", "sp", "ext0", "ext1", "ext2", "ext3"}
CONDITIONS = {"eq": "zf", "neq": "!zf", "gt": "!zf & !mf", "ge": "!mf", "lt": "mf", "le": "mf | zf", "nn": "!nf", "c": "cf",
              "v": "vf", "e": "ef", "l": "lf", "nr": "!rf", "niu0": "!iu0", "iu0": "iu0", "iu1": "iu1"}


class Effect(teak.NamedTuple):
    evidence: str
    text: str
    note: str


def effects():
    """{pattern: Effect} of each instruction that a TeakLite has."""
    out, wanted = {}, {row["pattern"] for row in teak.read(teak.INSTRUCTIONS, teak.FIELDS) if row["set"] in teak.VARIANTS["tl"][0]}
    for row in teak.read(EFFECTS, FIELDS):
        if row["pattern"] in out or row["pattern"] not in wanted or row["evidence"] not in EVIDENCE:
            raise teak.FormatError(f"{EFFECTS.name}: {row}")
        out[row["pattern"]] = Effect(row["evidence"], row["effect"], row["note"])
    if wanted - out.keys():
        raise teak.FormatError(f"{EFFECTS.name} hasn't got {sorted(wanted - out.keys())}")
    return out


def quoted(text):
    return f'"{text}"'


class Maker:
    """The parts of the specification, collected while the instructions are made."""

    def __init__(self):
        self.tokens = {}            # field -> its definition
        self.attached = {}          # field -> ("variables" or "names", values)
        self.tables = {}            # name of a table -> its constructors
        self.constructors = []

    # fields and tables

    def field(self, name, low, bits, signed=False, word="first"):
        self.tokens[word, name] = f"{name}=({low},{low + bits - 1})" + (" signed" if signed else "")
        return name

    def attach(self, how, name, low, values):
        """A field that stands for registers or names, one for each value; None where it has none."""
        bits = (len(values) - 1).bit_length()
        self.attached[self.field(name, low, bits)] = (how, values)
        return name

    def raw(self, low, bits):
        return self.field(f"f{low}_{bits}", low, bits)

    def table(self, name, lines):
        if name not in self.tables:
            self.tables[name] = list(lines())
        return name

    @staticmethod
    def among(field, values, bits):
        """The constraint that a field has one of these values, or "" if they are all."""
        values = sorted(values)
        if len(values) == 1 << bits:
            return ""
        runs, start = [], values[0]
        for value, after in zip(values, [*values[1:], None]):
            if after != value + 1:
                runs.append((start, value))
                start = after
        parts = []
        for first, last in runs:
            if first == last:
                parts.append(f"{field}={first}")
            elif first == 0:
                parts.append(f"{field}<{last + 1}")
            elif last == (1 << bits) - 1:
                parts.append(f"{field}>{first - 1}")
            else:
                parts.append(f"({field}>{first - 1} & {field}<{last + 1})")
        return parts[0] if len(parts) == 1 else f"({' | '.join(parts)})"

    # operands

    def constant(self, kind, low):
        """A number: with a sign it is written in decimals, which only names can do."""
        bits, name = kind.bits, f"{kind.name}_{low}"

        def lines():
            if kind.how == "number":
                value = self.field(f"{name}v", low, bits)
                yield f"{value} is {value} {{ export *[const]:2 {value}; }}"
                return
            shown = self.attach("names", f"{name}n", low, [kind.show(value) for value in range(1 << bits)])
            value = self.field(f"{name}v", low, bits, signed=True)
            yield f"{shown} is {shown} & {value} {{ export *[const]:2 {value}; }}"
        return self.table(name, lines)

    def source(self, kind, low, how):
        """A register that is read: 16 bits of it ("low"), the same behind the limiter of a store
        ("sat"), or 40 bits with the 16 in the upper half ("high")."""
        def lines():
            raw, names = self.raw(low, 5), kind.values
            plain = [i for i, name in enumerate(names) if name not in ("pc", "p0", *WHOLE, *STATUS)
                     and not (how == "sat" and name in HALVES)]
            reg = self.attach("variables", f"reg_{how}_{low}", low, [name if i in plain else None for i, name in enumerate(names)])
            get = f"local v:5 = sext({reg}) << 16; export v;" if how == "high" else f"export {reg};"
            yield f"{reg} is {self.among(raw, plain, 5)} & {reg} {{ {get} }}"
            for i, name in enumerate(names):
                if i in plain:
                    continue
                if name in STATUS or name == "p0":
                    body = f"local v:2; get_{'p0h' if name == 'p0' else name}(v);"
                elif name == "pc":
                    body = f"local v:2 = {self.next_word()};"
                elif name in HALVES:
                    body = f"local v:2; saturated(v, {HALVES[name]}, {2 if name.endswith('h') else 0});"
                elif how == "high":
                    yield f"{name} is {raw}={i} & {name} {{ export {name}; }}"
                    continue
                else:
                    body = f"local v:2 = {name}l;"
                shown = name if name in NAMED else quoted(name)
                known = f" & {name}" if name in NAMED else " & next_word" if name == "pc" else ""
                export = " local w:5 = sext(v) << 16; export w;" if how == "high" else " export v;"
                yield f"{shown} is {raw}={i}{known} {{ {body}{export} }}"
        return self.table(f"{kind.name}_{how}_{low}", lines)

    def limited(self, kind, low):
        """Half of an accumulator on its way to a register or to memory."""
        def lines():
            raw = self.raw(low, kind.bits)
            for i, name in enumerate(kind.values):
                yield (f"{name} is {raw}={i} & {name} {{ local v:2; saturated(v, {HALVES[name]}, {2 if name.endswith('h') else 0});"
                       " export v; }")
        return self.table(f"{kind.name}_sat_{low}", lines)

    def stepped(self, kind, low, step_low, space="data", straight=False):
        """What an address register points at, and its step behind that."""
        def lines():
            raw, raw_step = self.raw(low, kind.bits), self.raw(step_low, 2)
            allowed = [i for i, name in enumerate(kind.values) if name and i not in kind.extended]
            limit = self.among(raw, allowed, kind.bits)
            names = [name if i in allowed else None for i, name in enumerate(kind.values)]
            reg = self.attach("variables", f"{kind.name}r_{low}", low, names)
            mode = self.attach("variables", f"{kind.name}m_{low}", low, [name and f"md{name[1]}" for name in names])
            config = self.attach("variables", f"{kind.name}c_{low}", low, [name and ("cfgi" if int(name[1]) < 4 else "cfgj") for name in names])
            front = quoted("[code:" if space == "code" else "[")
            for i, step in enumerate(teak.kinds()["step"].values):
                shown = f'{front}^{reg}^"{step}]"'
                is_ = " & ".join(filter(None, [limit, reg, f"{raw_step}={i}", "" if straight or not step else f"{mode} & {config}"]))
                by = {"": "", "+": "1:2", "-": "0xffff:2", "+s": "by"}[step]
                body = "local at:2 = " + reg + ";"
                if step == "+s":
                    is_ += "" if not straight else f" & {config}"
                    body += f" local by:2; config_step(by, {config});"
                if step:
                    body += f" {reg} = {reg} + {by};" if straight else f" step({reg}, {by}, {mode}, {config});"
                yield f"{shown} is {is_} {{ {body} export *[{space}]:2 at; }}"
        return self.table(f"{space}{'_straight' if straight else ''}_{kind.name}_{low}_{step_low}", lines)

    def step_of_r0(self, low, brackets):
        def lines():
            raw = self.raw(low, 2)
            for i, step in enumerate(teak.kinds()["step"].values):
                shown = f'"["^r0^"{step}]"' if brackets else f'r0^"{step}"'
                by = {"": "", "+": "1:2", "-": "0xffff:2", "+s": "by"}[step]
                body = "local by:2; config_step(by, cfgi); " if step == "+s" else ""
                yield f"{shown} is {raw}={i} & r0 {{ {body}{f'step(r0, {by}, md0, cfgi);' if step else ''} }}"
        return self.table(f"r0{'m' if brackets else ''}_{low}", lines)

    def condition(self, low):
        def lines():
            raw = self.raw(low, 4)
            for i, name in enumerate(teak.kinds()["cond"].values):
                if i:
                    yield f"{quoted(name)} is {raw}={i} {{ local v:1 = {CONDITIONS[name]}; export v; }}"
        return self.table(f"cond_{low}", lines)

    def named(self, kind, low):
        """A choice that has only a name."""
        return self.attach("names", f"{kind.name}n_{low}", low, list(kind.values))

    def word(self, kind):
        """The second word: a number, an address in one of the memories, or a distance from r7."""
        whole = self.field("word", 0, 16, word="second")

        def number():
            yield f"{whole} is {whole} {{ export *[const]:2 {whole}; }}"

        def data():
            yield f'"["^{whole}^"]" is {whole} {{ export *[data]:2 {whole}; }}'

        def code():
            yield f"{whole} is {whole} {{ export *[code]:2 {whole}; }}"

        def frame():
            sign = self.field("word_sign", 15, 1, word="second")
            signed = self.field("word_signed", 0, 16, signed=True, word="second")
            yield f'"["^r7^"+"^{signed}^"]" is {sign}=0 & {signed} & r7 {{ local at:2 = r7 + {signed}; export *[data]:2 at; }}'
            yield f'"["^r7^{signed}^"]" is {sign}=1 & {signed} & r7 {{ local at:2 = r7 + {signed}; export *[data]:2 at; }}'
        name, lines = {"imm16": ("number", number), "data16": ("data", data), "code16": ("code", code), "r7imm16": ("frame", frame)}[kind]
        return self.table(f"word_{name}", lines)

    def block(self):
        """The last word of a block that repeats. It is the instruction there or the second word of the
        one before, which its length decides (tail1, tail2). The block starts behind this instruction."""
        word = self.field("word", 0, 16, word="second")

        def lines(end, last, value):
            yield (f"{last} is {word} [ {last} = {value}; start = inst_start + 2; {end} = 1; globalset({last}, {end});"
                   f" globalset({last}, start); ] {{ export *[code]:2 {last}; }}")
        self.table("block_two", lambda: lines("end2", "before", f"{word} - 1"))
        self.table("block_one", lambda: lines("end1", "last", f"{word} + 0"))
        return self.table("block_last", lambda: ["block_one is block_one & block_two { export block_one; }"])

    def next_word(self):
        """The address behind an instruction as a number, which in an effect inst_next has in bytes."""
        any_word = self.raw(0, 16)
        return self.table("next_word", lambda: [f"to is {any_word} [ to = inst_next + 0; ] {{ export *[const]:2 to; }}"])

    def tables_of_flow(self):
        """What comes behind an instruction that rep repeats, or that is the last one of a block."""
        start = self.table("block_start", lambda: ["start is start { export *[code]:2 start; }"])
        again = "if (repc == 0) goto <once>; repc = repc - 1; goto inst_start; <once>"
        block = f"if (bcn == 0) goto <done>; if (lc == 0) goto <last>; lc = lc - 1; goto {start}; <last> leave_block(); <done>"
        for name, words, repeats in (("tail1", 1, again), ("tail2", 2, again), ("tail1_nop", 1, "repc = 0;")):      # nops only wait
            self.table(name, lambda words=words, repeats=repeats: [
                f"is repeated=0 & end{words}=0 {{ }}",
                f"is repeated=1 & end{words}=0 {{ {repeats} }}",
                f"is repeated=0 & end{words}=1 & {start} {{ {block} }}",
                f"is repeated=1 & end{words}=1 & {start} {{ {repeats} {block} }}"])

    # instructions

    def split(self, row, effect):
        """The cases of a row, by the fields whose value changes what is written or done."""
        cases = [Case(self, row, effect, {})]
        for letter, (name, _) in sorted(row.fields.items()):
            kind = teak.kinds()[name]
            allowed = [value for value in range(1 << kind.bits)
                       if not (kind.how == "names" and kind.values[value] is None or value in kind.extended
                               or value in row.excluded.get(letter, ()))]
            groups = collections.defaultdict(list)
            for value in allowed:
                groups[self.group(row, effect.text, letter, kind, value)].append(value)
            cases = [case.with_(letter, Group(*group)) for case in cases for group in groups.items()]
        return cases

    @staticmethod
    def group(row, effect, letter, kind, value):
        """How one constructor treats a value of a field, together with others of the same group."""
        name = kind.show(value)
        if f"{{{letter}}}" in row.name or kind.name in ("swap", "bank"):
            return name
        if kind.name == "cond":
            return "if" if value else "always"
        if f"{{{letter}}});" in effect and "shift(" in effect and kind.how == "signed":
            return "left" if kind.signed(value) >= 0 else "right"
        written, changed = f"load({{{letter}}}" in effect, effect.startswith(f"{{o}}({{{letter}}}")
        if written and name in HALVES:
            return name[2:]
        if kind.name not in ("register", "registerp"):
            return "any"
        if written or changed:
            if changed and name in ("pc", *WHOLE):
                return "undefined"
            return name if name in ("pc", *STATUS) else "whole" if name in WHOLE else "one"
        if name in (*WHOLE, "p0h") and re.search(rf"(load|round|{{o}})\(.*, {{{letter}(:sat)?}}\);$", effect):
            if row.fields.get("o", ("",))[0] == "alm_half":
                return "undefined"
            if row.fields.get("o", ("alu",))[0] == "alu":
                return "whole" if name in ("a0", "a1") else "any" if name == "p0h" else name
        return "any"

    def text(self, bits=BITS):
        """The whole specification."""
        self.tables_of_flow()
        table = effects()
        source = teak.read(teak.INSTRUCTIONS, teak.FIELDS)
        for line, row in zip(source, teak.rows()):
            if row.set in teak.VARIANTS["tl"][0]:
                self.constructors += [case.text() for case in self.split(row, table[line["pattern"]])]
        out = [f"# Made by tools/{Path(__file__).name}: don't edit it", *(f'@define {name} "{value}"' for name, value in {
            "ACC": bits, "SIGN": bits - 1, "PAD": 40 - bits, "MASK": hex((1 << bits) - 1), "LEAST": hex((1 << 40) - (1 << bits - 1))}.items()),
               '@include "teaklite.sinc"', ""]
        for word in ("first", "second"):
            fields = [definition for (of, _), definition in sorted(self.tokens.items()) if of == word]
            out += [f"define token {word} (16)", *(f"    {field}" for field in fields), ";", ""]
        groups = collections.defaultdict(list)
        for name, (how, values) in sorted(self.attached.items()):
            groups[how, tuple(values)].append(name)
        for (how, values), names in groups.items():
            shown = " ".join("_" if v is None else quoted(v) if how == "names" else v for v in values)
            out.append(f"attach {how} [ {' '.join(names)} ] [ {shown} ];")
        out.append("")
        for name, lines in self.tables.items():
            out += [f"{name}: {line}" for line in lines] + [""]
        return "\n".join([*out, *self.constructors]) + "\n"


class Group(teak.NamedTuple):
    """Values of a field that a constructor treats alike (Maker.group)."""
    how: str
    values: list


class Case:
    """An instruction with some of its fields narrowed down to the values that work alike."""

    def __init__(self, maker, row, effect, chosen):
        self.maker, self.row, self.effect, self.chosen = maker, row, effect, chosen
        self.symbols = {}           # what each letter of the row stands for
        self.used = []              # the symbols that its pattern has to name
        self.go = None              # where a jump by loading pc goes

    def with_(self, letter, group):
        return Case(self.maker, self.row, self.effect, {**self.chosen, letter: group})

    def kind(self, letter):
        return teak.kinds()[self.row.fields[letter][0]]

    def low(self, letter):
        return self.row.fields[letter][1]

    def name(self, letter):
        """What the first value of a field says, for groups where that is enough."""
        return self.kind(letter).show(self.chosen[letter].values[0])

    def how(self, letter):
        return self.chosen[letter].how if letter in self.chosen else ""

    @property
    def operation(self):
        return self.name("o") if "o" in self.row.fields else self.row.name

    def use(self, symbol):
        if symbol not in self.used:
            self.used.append(symbol)
        return symbol

    # the text

    PIECES = re.compile(r"\[code:{(?P<cn>\w)}{(?P<cs>\w)}\]|\[page:{(?P<page>\w)}\]|\[r0{(?P<rm>\w)}\]|r0{(?P<rs>\w)}|\[code:{(?P<ca>\w)}\]"
                        r"|\[r7{(?P<frame>\w)}\]|\[{(?P<n>\w)}{(?P<s>\w)}\]|\[{(?P<at>w)}\]|{(?P<one>\w+)}|(?P<name>\b[a-z]+\d?\b)|(?P<other>.)")

    def shown(self):
        """The operands as SLEIGH writes them; fills in self.symbols, what each letter stands for."""
        out = []
        for piece in self.PIECES.finditer(self.row.operands):
            found = {name: value for name, value in piece.groupdict().items() if value is not None}
            out += self.piece(found, piece[0])
        text, line = [], ""
        for literal, value in out:          # what is written as it is goes between one pair of marks
            if literal:
                line += value
                continue
            text += [quoted(line)] * bool(line) + [value]
            line = ""
        return "^".join(text + [quoted(line)] * bool(line))

    def piece(self, found, text):
        maker, fields = self.maker, self.row.fields
        if "cn" in found or "n" in found:
            letter, step = found.get("cn") or found["n"], found.get("cs") or found["s"]
            kind = self.kind(letter)
            if kind.name == "arrn":     # the registers that ar0 and ar1 name aren't TeakLite's
                return [(True, "["), (False, self.use(maker.named(kind, self.low(letter)))),
                        (False, self.use(maker.named(self.kind(step), self.low(step)))), (True, "]")]
            straight = "dmod" in self.row.operands
            space = "code" if "cn" in found else "data"
            self.symbols[letter] = maker.stepped(kind, self.low(letter), self.low(step), space, straight)
            return [(False, self.use(self.symbols[letter]))]
        if "rm" in found or "rs" in found:
            letter = found.get("rm") or found["rs"]
            self.symbols[letter] = maker.step_of_r0(self.low(letter), "rm" in found)
            return [(False, self.use(self.symbols[letter]))]
        if "page" in found:
            low = self.low(found["page"])
            field = maker.field(f"page_{low}", low, 8)
            self.symbols[found["page"]] = maker.table(f"paged_{low}", lambda: [
                f'"[page:"^{field}^"]" is {field} {{ local at:2 = (zext(page) << 8) | {field}; export *[data]:2 at; }}'])
            return [(False, self.use(self.symbols[found["page"]]))]
        if "frame" in found and found["frame"] != "w":
            low = self.low(found["frame"])
            distance = maker.constant(self.kind(found["frame"]), low)
            self.symbols[found["frame"]] = maker.table(f"frame_{low}", lambda: [
                f'"["^r7^{distance}^"]" is r7 & {distance} {{ local at:2 = r7 + {distance}; export *[data]:2 at; }}'])
            return [(False, self.use(self.symbols[found["frame"]]))]
        if "ca" in found:
            return [(True, "[code:"), (False, self.operand(found["ca"])), (True, "]")]
        if "at" in found or found.get("frame") == "w" or found.get("one") == "w":
            symbol = maker.word("code16" if self.jumps and "one" in found else self.row.second)
            self.symbols["w"] = symbol
            return [(False, symbol)]
        if found.get("one") == "far":
            self.symbols["far"] = maker.block() if self.row.flow == "block" else maker.word("code16")
            return [(False, self.symbols["far"])]
        if "one" in found:
            letter = found["one"]
            if letter in fields and self.kind(letter).name == "cond":
                if self.how(letter) == "always":
                    self.symbols[letter] = None
                    return []
                return [(True, ", ")] * (self.row.operands != "{c}") + [(False, self.operand(letter))]
            return [(False, self.operand(letter))]
        if found.get("name") in NAMED:
            return [(False, self.use(found["name"]))]
        return [(True, text)]

    def operand(self, letter):
        """The symbol that writes a field that stands alone."""
        maker, kind, low = self.maker, self.kind(letter), self.low(letter)
        if kind.name == "cond":
            symbol = maker.condition(low)
        elif kind.name == "code_near":
            def lines():
                near = maker.field("near", low, 7, signed=True)
                yield f"to is {near} [ to = inst_next + {near}; ] {{ export *[code]:2 to; }}"
            symbol = maker.table("near_code", lines)
        elif kind.name in ("register", "registerp"):
            return self.register(letter, kind, low)
        elif kind.name == "bank":           # its text is a name for each value; none is a space for Ghidra
            values = tuple(None if value in kind.extended else kind.show(value) or " " for value in range(1 << kind.bits))
            symbol = maker.named(kind._replace(values=values), low)
        elif kind.how in ("number", "signed"):
            symbol = maker.constant(kind, low)
        elif kind.name == "swap":
            symbol = maker.named(kind, low)
        elif f"{{{letter}:sat}}" in self.effect.text:
            symbol = maker.limited(kind, low)
        else:
            symbol = maker.attach("variables", f"{kind.name}_{low}", low, list(kind.values))
        self.symbols[letter] = self.use(symbol)
        return symbol

    def register(self, letter, kind, low):
        """One of the 32 registers: written, or read in one of the ways of Maker.source."""
        maker, how = self.maker, self.how(letter)
        if how in ("pc", *STATUS):          # its name is all there is
            self.symbols[letter] = how
            return quoted(how)
        if how in ("any", "undefined", "p0"):
            read = re.search(rf"{{{letter}:(sat|high)}}", self.effect.text)
            self.symbols[letter] = self.use(maker.source(kind, low, read[1] if read else "low"))
            return self.symbols[letter]
        label, names = {"whole": ("whole", {"a0", "a1"}), "l": ("half", HALVES), "h": ("half", HALVES)}.get(
            how, ("one", set(kind.values) - {"pc", *WHOLE, *STATUS}))
        self.symbols[letter] = self.use(maker.attach("variables", f"{label}_{low}", low, [n if n in names else None for n in kind.values]))
        return self.symbols[letter]

    # the effect

    @property
    def jumps(self):
        return self.row.flow.startswith("pc=") and self.name(self.row.flow[3:]) == "pc"

    def accumulator(self, letter):
        """The whole accumulator that a field names half of."""
        kind, low = self.kind(letter), self.low(letter)
        return self.use(self.maker.attach("variables", f"{kind.name}a_{low}", low,
                                          [HALVES.get(name, name if name in ("a0", "a1", "b0", "b1") else None) for name in kind.values]))

    def other(self, letter):
        """The other of a0 and a1."""
        return self.use(self.maker.attach("variables", f"other_{self.low(letter)}", self.low(letter), ["a1", "a0"]))

    def symbol(self, letter, how):
        """What {letter:how} stands for in the effect."""
        if how == "whole":
            return self.accumulator(letter)
        if how == "other":
            return self.other(letter)
        if how == "low":
            return self.use(self.maker.attach("variables", f"{self.kind(letter).name}l_{self.low(letter)}", self.low(letter),
                                              [f"{name}l" for name in self.kind(letter).values]))
        if how == "reg":
            kind, low = self.kind(letter), self.low(letter)
            return self.use(self.maker.attach("variables", f"{kind.name}r_{low}", low,
                                              [name if i not in kind.extended else None for i, name in enumerate(kind.values)]))
        return self.symbols[letter]

    def statements(self):
        if "inst_next" in self.effect.text:
            self.use(self.maker.next_word())
        text = re.sub(r"{(\w+):(\w+)}", lambda m: self.symbol(m[1], m[2]), self.effect.text.replace("inst_next", "next_word"))
        for call, make in {"load": self.load, "swap": self.swap, "bank": self.bank, "jump": self.jump, "when": self.when,
                           "round": self.round, "shift": self.shift, "{o}": self.operate}.items():
            text = re.sub(rf"(?<![\w.]){re.escape(call)}\((.*?)\);(?= |$)", lambda m, make=make: make(*m[1].split(", ")), text)
        text = re.sub(r"{(\w+)}", lambda m: self.symbols[m[1]], text)
        return text.replace("<end>", "") if self.how("c") == "always" else text

    def operate(self, *operands):
        """The operation {o}, whose macro depends on what it works on."""
        name, kind = self.operation, self.row.fields["o"][0]
        how = self.how("r")
        if how == "undefined":
            return "undefined_effect();"
        if name == "copy":
            operands = [*operands, self.other("a")]
        if kind == "alb":
            name = {"tst0": "tst0v", "tst1": "tst1v"}.get(name, name)
            if how in STATUS:
                keep = "" if name in ("tst0v", "tst1v", "cmpv") else f" set_{how}(v);"
                return f"local v:2; get_{how}(v); {name}(v, {operands[1]});{keep}"
        elif how == "p0":
            return f"local v:5; product(v); {name}40({operands[0]}, v);"
        elif how == "whole":
            name += "40"
        elif name == "and" and self.row.fields.get("v", ("",))[0] == "u8":
            name = "and_short"
        return f"{name}({', '.join(operands)});"

    def load(self, target, value):
        """A register or an accumulator gets 16 bits, or all of another accumulator or the product."""
        letter = target[1]
        kind, how, name = self.kind(letter), self.how(letter), self.name(letter)
        if how == "pc":
            return self.jump_to(value)
        origin = next((x for x in self.row.fields if x != letter and self.symbols.get(x) == value), None)
        if origin and self.how(origin) in ("whole", "p0"):
            get = "local v:5; product(v);" if self.how(origin) == "p0" else f"local v:5 = {value};"
            if kind.name == "register":     # the lowest bit says which accumulator gets the product
                target = self.use(self.maker.attach("variables", f"product_{self.low(letter)}", self.low(letter), ["a0", "a1"]))
            return f"{get} {target} = v; flags({target});"
        if how in STATUS:
            return f"set_{how}({value});"
        if how in ("l", "h"):
            acc = self.accumulator(letter)
            return f"{acc} = {f'zext({value})' if how == 'l' else f'sext({value}) << 16'}; flags({acc});"
        if how == "whole" or name in ("a0", "a1", "b0", "b1"):
            return f"{target} = sext({value}); flags({target});"
        return f"{target} = {value};"

    def jump_to(self, value):
        """A jump by loading pc, which text() finishes: behind a push of a constant it is a call."""
        if self.row.name == "pop":
            return f"local to:2 = {value}; return [to];"
        if value == "{w}" and self.row.second == "imm16":
            self.go = self.symbols["w"]
            return ""
        self.go = "[to]"
        return f"local to:2 = {value};"

    def swap(self, _):
        out = []
        for part in reversed(self.name("x").split(":")):      # the flags are those of a0
            if "<>" in part:
                a, b = part.split("<>")
                out.append(f"exchange5({a}, {b}); flags({a});")
            else:
                first, middle, last = part.split(">")
                out.append(f"local t:5 = {middle}; {middle} = {first}; {last} = t; flags({last if last.startswith('a') else middle});")
        return " ".join(out)

    def bank(self, _):
        return " ".join(f"exchange2({name}, {name}b);" for name in self.name("v").split())

    def jump(self, _, target):
        if self.symbols["c"]:
            return f"if ({self.symbols['c']}) goto {target};"
        return f"goto {target};"

    def when(self, _):
        return f"if (!{self.symbols['c']}) goto <end>;" if self.symbols["c"] else ""

    def round(self, acc, value):
        if self.how("r") == "p0":
            return f"local v:5; product(v); round40({acc}, v);"
        return f"round{40 if self.how('r') == 'whole' else 16}({acc}, {value});"

    def shift(self, to, value, by):
        if self.how(by[1]) == "left":
            return f"local by:2 = {by}; shift_left({to}, {value}, by);"
        return f"local by:2 = 0 - {by}; shift_right({to}, {value}, by);"

    def constraint(self):
        """The bits of the first word."""
        parts, bit = [], 15
        while bit >= 0:         # a field for each run of bits that are fixed
            low = bit
            while low >= 0 and self.row.mask >> low & 1:
                low -= 1
            if low < bit:
                width = bit - low
                parts.append(f"{self.maker.raw(low + 1, width)}={self.row.base >> low + 1 & (1 << width) - 1}")
            bit = low - 1 if low == bit else low
        for letter, (_, values) in sorted(self.chosen.items()):
            bits, low = self.kind(letter).bits, self.low(letter)
            parts.append(self.maker.among(self.maker.raw(low, bits), values, bits))
        return " & ".join(filter(None, parts))

    def text(self):
        """The constructor, or for a jump by loading pc the two."""
        row, shown, pattern, body, actions, tail = self.row, self.shown(), self.constraint(), self.statements(), "", ""
        always = self.how("c") != "if"
        stops = row.flow in ("return", "jump") and always or row.flow in ("call", "return+2", "trap") or self.jumps
        if row.name == "rep":
            actions = "[ repeated=1; globalset(inst_next, repeated); ] "
        elif row.name == "push" and row.second:
            actions = "[ pushed=1; globalset(inst_next, pushed); ] "
        if row.name not in ("rep", "bkrep") and not stops:
            tail = "tail2" if row.second else "tail1_nop" if row.name == "nop" else "tail1"
            body += f" build {tail};"
        is_ = " & ".join(filter(None, [pattern, *self.used, tail]))
        if row.second:
            is_ += "; " + " & ".join(self.symbols[letter] for letter in ("w", "far") if letter in self.symbols)
        ways = [("pushed=0 & ", f" goto {self.go};"), ("pushed=1 & ", f" call {self.go};")] if self.go else [("", "")]
        return "\n".join(f":{self.operation} {shown} is {context}{is_} {actions}{{ {' '.join((body + goes).split())} }}" for context, goes in ways)


def make(bits=BITS):
    return Maker().text(bits)


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    Path(sys.argv[1]).write_text(make())


if __name__ == "__main__":
    main()
