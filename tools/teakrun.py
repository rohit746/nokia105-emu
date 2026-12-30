"""Assembles and runs short programs of ours for a TeakLite, by docs/teak-instructions.csv.

    words = assemble(text)          # {place: word}
    core = Core(code, data)         # two objects with [place]: the memories, by words
    core.step()

The text has the notation of tools/teak.py, a source before its destination. "at_NAME:" is a label,
"org 0x20" goes on at a place, and what is behind ";" is a remark. callr and distances of 16 bits from r7
can't be written. Core has the instructions that
tools/romcopy/dsp.teak needs and stops at any other. What they do is from docs/teak-effects.csv;
tools/dsprom.py ghidra has Ghidra's emulator, which is made from that table, run the same program.
"""
import functools
import re

import teak

NUMBER = re.compile(r"\b0x[0-9a-f]+\b")
LABEL = re.compile(r"\bat_\w+")
SOME = 0x1234                   # stands for the second word in index()
WIDTH = 36                      # bits of an accumulator


class Unknown(ValueError):
    """A line that is no instruction of a TeakLite, or an instruction that Core doesn't have."""


def plain(text):
    return NUMBER.sub(lambda m: f"{int(m[0], 16):#x}", " ".join(text.split()))


@functools.cache
def index():
    """{(text, whether it has a second word): first word}, with # for the number that is the second."""
    out = {}
    for word, row in enumerate(teak.lookup("tl")):
        if row and row.name not in ("brr", "callr"):       # those have a distance in place of an address
            text = plain(teak.decode([word, SOME], 0, "tl").text)
            out.setdefault((text.replace(f"{SOME:#x}", "#") if row.second else text, bool(row.second)), word)
    return out


def encode(text, at=0):
    """The words of one instruction; of two forms the one without a second word."""
    text = plain(text)
    m = re.fullmatch(r"brr (0x[0-9a-f]+)(?:, (\w+))?", text)
    if m:
        distance, conditions = int(m[1], 16) - at - 1, teak.kinds()["cond"].values
        if not -64 <= distance < 64 or (m[2] or "always") not in conditions:
            raise Unknown(f"{at:#06x}: {text}")
        return [0x5000 | (distance & 0x7f) << 4 | conditions.index(m[2] or "always")]
    if (text, False) in index():
        return [index()[text, False]]
    for number in NUMBER.finditer(text):
        word = index().get((text[:number.start()] + "#" + text[number.end():], True))
        if word is not None and int(number[0], 16) < 0x10000:
            return [word, int(number[0], 16)]
    raise Unknown(f"{at:#06x}: {text}")


def assemble(source):
    lines, labels, at = [], {}, 0
    for line in source.splitlines():
        line = line.partition(";")[0].strip()
        if line.startswith("org "):
            at = int(line[4:], 16)
        elif line.endswith(":") and LABEL.fullmatch(line[:-1]) and line[:-1] not in labels:
            labels[line[:-1]] = at
        elif line:
            lines.append((at, line))
            # only jumps and blocks have labels, and the length of those doesn't depend on the address
            at += len(encode(LABEL.sub(hex(at), line), at))
    out = {}
    for at, line in lines:
        missing = set(LABEL.findall(line)) - labels.keys()
        if missing:
            raise Unknown(f"{line}: no label {', '.join(missing)}")
        for place, word in enumerate(encode(LABEL.sub(lambda m: hex(labels[m[0]]), line), at), at):
            if place in out:
                raise Unknown(f"{place:#06x} is there twice")
            out[place] = word
    return out


def signed(value, bits=16):
    value &= (1 << bits) - 1
    return value - (value >> bits - 1 << bits)


@functools.cache
def pointer(name):
    m = re.fullmatch(r"\[(?:code:)?(r[0-5])(\+?)\]", name)
    if not m:
        raise Unknown(f"the address {name}")
    return m[1], len(m[2])


class Core:
    """One TeakLite without interrupts."""
    REGISTERS = {"r0", "r1", "r2", "r3", "r4", "r5", "r7", "y0", "sp", "cfgi", "cfgj", "st0", "st1", "st2"}

    def __init__(self, code, data):
        self.code, self.data, self.pc = code, data, 0
        self.regs = dict.fromkeys(self.REGISTERS, 0)
        self.acc = {"a0": 0, "a1": 0}       # with their sign
        self.zero = False
        self.repeat, self.block = 0, None   # of rep: how often again; of bkrep: [first, last word, how often again]

    def read(self, name):
        """A source as a number of sixteen bits."""
        if name.startswith("0x"):
            return int(name, 16) & 0xffff
        if name.startswith("["):
            return self.data[self.address(name)]
        if name in ("a0l", "a1l"):
            return self.acc[name[:2]] & 0xffff
        if name in self.REGISTERS:
            return self.regs[name]
        raise Unknown(f"{self.pc:#06x}: reads {name}")

    def write(self, name, value):
        if name.startswith("["):
            self.data[self.address(name)] = value
        elif name in self.acc:
            self.accumulate(name, signed(value))
        elif name in self.REGISTERS:
            self.regs[name] = value
        else:
            raise Unknown(f"{self.pc:#06x}: writes {name}")

    def accumulate(self, name, value):
        if name not in self.acc:
            raise Unknown(f"{self.pc:#06x}: changes {name}")
        self.acc[name] = signed(value, WIDTH)
        self.zero = self.acc[name] == 0

    def address(self, name):
        """The address in [r0], or in [r0+], which adds 1 to it afterwards."""
        register, step = pointer(name)
        at = self.regs[register]
        self.regs[register] = at + step & 0xffff
        return at

    def step(self):
        at = self.pc
        found = decoded(self.code[at], self.code[at + 1 & 0xffff])
        if found is None:
            raise Unknown(f"{at:#06x}: {self.code[at]:#06x} is no instruction")
        ins, given, length, name = found
        self.pc = at + length
        self.run(name, given, ins, at)
        if name == "rep":
            return
        if self.repeat:
            self.repeat, self.pc = self.repeat - 1, at
            return
        if self.block and at + length - 1 == self.block[1]:
            if self.block[2]:
                self.block[2], self.pc = self.block[2] - 1, self.block[0]
            else:
                self.block = None

    def run(self, name, given, ins, at):
        if name in ("nop", "dint"):
            return
        if name == "mov":
            self.write(given[1], self.read(given[0]))
        elif name == "movp" and given[0].startswith("[code:r"):
            self.write(given[1], self.code[self.address(given[0])])
        elif name in ("br", "brr"):
            taken = {"always": True, "eq": self.zero, "neq": not self.zero}[given[1] if len(given) > 1 else "always"]
            # decoded() has every instruction at 0, which counts for a distance
            self.pc = (ins.target + (at if name == "brr" else 0) if taken else self.pc) & 0xffff
        elif name == "rep" and given[0].startswith("0x"):
            self.repeat = int(given[0], 16)
        elif name == "bkrep" and self.block is None:
            self.block = [self.pc, ins.target, self.read(given[0])]
        elif name == "clr":
            self.accumulate(given[0], 0)
        elif name == "addv":
            value = signed(self.read(given[1])) + int(given[0], 16) & 0xffff
            self.write(given[1], value)
            self.zero = value == 0
        elif name == "cmpv":
            self.zero = self.read(given[1]) == int(given[0], 16)
        elif name in ("cmp", "sub", "addl", "and", "or") and given[1] in self.acc:
            old, value = self.acc[given[1]], self.read(given[0])
            if name == "cmp":
                self.zero = old == signed(value)
            else:
                self.accumulate(given[1], {"sub": old - signed(value), "addl": old + value,
                                           "and": old & value, "or": old | value}[name])
        else:
            raise Unknown(f"{self.pc:#06x}: {ins.text}")


@functools.lru_cache(maxsize=0x10000)
def decoded(word, second):
    """An instruction, and its operands one by one."""
    ins = teak.decode([word, second], 0, "tl")
    return ins and (ins, [part.strip() for part in ins.operands.split(",")], ins.length, ins.name)
